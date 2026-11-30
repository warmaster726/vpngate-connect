#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* Footer: magic, 20 decimal script bytes, 20 decimal archive bytes, newline. */
#define FOOTER_MAGIC "VPGTRUN2"
#define FOOTER_MAGIC_SIZE 8U
#define FOOTER_DIGITS 20U
#define FOOTER_SIZE (FOOTER_MAGIC_SIZE + FOOTER_DIGITS + FOOTER_DIGITS + 1U)
#define EMBEDDED_DELIMITER "\n__VPNGATE_EMBEDDED_DATA_V1__\n"
#define INTERNAL_EXTRACT_ARG "--vpngate-internal-extract-payload"
#define SELF_ENV_NAME "VPNGATE_RUN_SELF"

struct embedded_layout {
    off_t shell_offset;
    uint64_t shell_length;
    off_t archive_offset;
    uint64_t archive_length;
};

static int report_error(const char *operation)
{
    fprintf(stderr, "[error] %s: %s\n", operation, strerror(errno));
    return 1;
}

static int report_message(const char *message)
{
    fprintf(stderr, "[error] %s\n", message);
    return 1;
}

static int pread_exact(int fd, void *buffer, size_t length, off_t offset)
{
    size_t completed = 0;
    unsigned char *bytes = buffer;

    while (completed < length) {
        ssize_t amount = pread(fd, bytes + completed, length - completed,
                               offset + (off_t)completed);
        if (amount < 0 && errno == EINTR) {
            continue;
        }
        if (amount <= 0) {
            if (amount == 0) {
                errno = EIO;
            }
            return -1;
        }
        completed += (size_t)amount;
    }
    return 0;
}

static int parse_decimal(const unsigned char *digits, size_t length,
                         uint64_t *value)
{
    uint64_t result = 0;
    size_t index;

    for (index = 0; index < length; ++index) {
        unsigned int digit;
        if (digits[index] < (unsigned char)'0' ||
            digits[index] > (unsigned char)'9') {
            return -1;
        }
        digit = (unsigned int)(digits[index] - (unsigned char)'0');
        if (result > (UINT64_MAX - digit) / 10U) {
            return -1;
        }
        result = result * 10U + digit;
    }
    *value = result;
    return 0;
}

static int read_layout(int fd, struct embedded_layout *layout)
{
    struct stat metadata;
    unsigned char footer[FOOTER_SIZE];
    unsigned char delimiter[sizeof(EMBEDDED_DELIMITER) - 1U];
    unsigned char shell_header[2];
    unsigned char archive_header[2];
    uint64_t shell_length;
    uint64_t archive_length;
    off_t footer_offset;
    off_t archive_offset;
    off_t delimiter_offset;
    off_t shell_offset;
    const off_t delimiter_length = (off_t)(sizeof(EMBEDDED_DELIMITER) - 1U);

    if (fstat(fd, &metadata) < 0) {
        return report_error("Could not inspect the installer executable");
    }
    if (!S_ISREG(metadata.st_mode) || metadata.st_size < (off_t)FOOTER_SIZE) {
        return report_message("Installer executable has no valid embedded payload.");
    }

    footer_offset = metadata.st_size - (off_t)FOOTER_SIZE;
    if (pread_exact(fd, footer, sizeof(footer), footer_offset) < 0) {
        return report_error("Could not read the installer payload footer");
    }
    if (memcmp(footer, FOOTER_MAGIC, FOOTER_MAGIC_SIZE) != 0 ||
        footer[FOOTER_SIZE - 1U] != (unsigned char)'\n') {
        return report_message("Installer executable has an invalid payload footer.");
    }
    if (parse_decimal(footer + FOOTER_MAGIC_SIZE, FOOTER_DIGITS,
                      &shell_length) < 0 ||
        parse_decimal(footer + FOOTER_MAGIC_SIZE + FOOTER_DIGITS,
                      FOOTER_DIGITS, &archive_length) < 0 ||
        shell_length == 0 || archive_length == 0) {
        return report_message("Installer executable has invalid payload lengths.");
    }
    if (archive_length > (uint64_t)footer_offset) {
        return report_message("Installer archive length exceeds the executable size.");
    }
    archive_offset = footer_offset - (off_t)archive_length;
    if (archive_offset < delimiter_length) {
        return report_message("Installer payload is truncated before its delimiter.");
    }
    delimiter_offset = archive_offset - delimiter_length;
    if (shell_length > (uint64_t)delimiter_offset) {
        return report_message("Installer script length exceeds the executable size.");
    }
    shell_offset = delimiter_offset - (off_t)shell_length;

    if (pread_exact(fd, delimiter, sizeof(delimiter), delimiter_offset) < 0) {
        return report_error("Could not read the installer payload delimiter");
    }
    if (memcmp(delimiter, EMBEDDED_DELIMITER, sizeof(delimiter)) != 0) {
        return report_message("Installer executable has an invalid payload delimiter.");
    }
    if (pread_exact(fd, shell_header, sizeof(shell_header), shell_offset) < 0 ||
        shell_header[0] != (unsigned char)'#' ||
        shell_header[1] != (unsigned char)'!') {
        return report_message("Embedded installer script is missing its shell header.");
    }
    if (pread_exact(fd, archive_header, sizeof(archive_header), archive_offset) < 0 ||
        archive_header[0] != 0x1fU || archive_header[1] != 0x8bU) {
        return report_message("Embedded Desktop archive is not a gzip file.");
    }

    layout->shell_offset = shell_offset;
    layout->shell_length = shell_length;
    layout->archive_offset = archive_offset;
    layout->archive_length = archive_length;
    return 0;
}

static int copy_range(int source_fd, off_t source_offset, uint64_t length,
                      int destination_fd)
{
    unsigned char buffer[65536];

    while (length > 0) {
        size_t requested = length > (uint64_t)sizeof(buffer)
                               ? sizeof(buffer)
                               : (size_t)length;
        ssize_t amount;
        size_t written = 0;

        do {
            amount = pread(source_fd, buffer, requested, source_offset);
        } while (amount < 0 && errno == EINTR);
        if (amount <= 0) {
            if (amount == 0) {
                errno = EIO;
            }
            return -1;
        }

        while (written < (size_t)amount) {
            ssize_t output_amount = write(destination_fd, buffer + written,
                                          (size_t)amount - written);
            if (output_amount < 0 && errno == EINTR) {
                continue;
            }
            if (output_amount <= 0) {
                if (output_amount == 0) {
                    errno = EIO;
                }
                return -1;
            }
            written += (size_t)output_amount;
        }

        source_offset += (off_t)amount;
        length -= (uint64_t)amount;
    }
    return 0;
}

static int extract_archive(int source_fd, const struct embedded_layout *layout,
                           const char *destination_path)
{
    int destination_fd = open(destination_path,
                              O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                              S_IRUSR | S_IWUSR);
    int saved_errno;

    if (destination_fd < 0) {
        return report_error("Could not create temporary archive storage");
    }
    if (copy_range(source_fd, layout->archive_offset, layout->archive_length,
                   destination_fd) < 0) {
        saved_errno = errno;
        (void)close(destination_fd);
        (void)unlink(destination_path);
        errno = saved_errno;
        return report_error("Could not extract the embedded Desktop archive");
    }
    if (close(destination_fd) < 0) {
        saved_errno = errno;
        (void)unlink(destination_path);
        errno = saved_errno;
        return report_error("Could not finish writing the temporary archive");
    }
    return 0;
}

static int create_temporary_script(int source_fd,
                                   const struct embedded_layout *layout,
                                   char **script_path)
{
    const char *tmpdir = getenv("TMPDIR");
    const char *separator;
    const char *suffix = "vpngate-connect-installer.XXXXXX";
    size_t path_length;
    char *template;
    int script_fd;
    int saved_errno;

    if (tmpdir == NULL || tmpdir[0] != '/' || strchr(tmpdir, '\n') != NULL) {
        tmpdir = "/tmp";
    }
    separator = tmpdir[strlen(tmpdir) - 1U] == '/' ? "" : "/";
    path_length = strlen(tmpdir) + strlen(separator) + strlen(suffix) + 1U;
    template = malloc(path_length);
    if (template == NULL) {
        errno = ENOMEM;
        return report_error("Could not allocate a temporary script path");
    }
    (void)snprintf(template, path_length, "%s%s%s", tmpdir, separator, suffix);

    script_fd = mkstemp(template);
    if (script_fd < 0) {
        saved_errno = errno;
        free(template);
        errno = saved_errno;
        return report_error("Could not create a temporary installer script");
    }
    if (fchmod(script_fd, S_IRUSR | S_IWUSR) < 0 ||
        copy_range(source_fd, layout->shell_offset, layout->shell_length,
                   script_fd) < 0) {
        saved_errno = errno;
        (void)close(script_fd);
        (void)unlink(template);
        free(template);
        errno = saved_errno;
        return report_error("Could not extract the installer script");
    }
    if (close(script_fd) < 0) {
        saved_errno = errno;
        (void)unlink(template);
        free(template);
        errno = saved_errno;
        return report_error("Could not finish writing the installer script");
    }
    *script_path = template;
    return 0;
}

static int run_embedded_script(int source_fd,
                               const struct embedded_layout *layout,
                               int argc, char **argv)
{
    char executable_path[PATH_MAX];
    char *script_path = NULL;
    char **shell_argv = NULL;
    ssize_t path_length;
    pid_t child;
    int status;
    pid_t waited;
    int result;
    size_t index;

    path_length = readlink("/proc/self/exe", executable_path,
                           sizeof(executable_path) - 1U);
    if (path_length < 0) {
        return report_error("Could not locate the installer executable");
    }
    if ((size_t)path_length >= sizeof(executable_path) - 1U) {
        return report_message("Installer executable path is too long.");
    }
    executable_path[path_length] = '\0';
    if (setenv(SELF_ENV_NAME, executable_path, 1) < 0) {
        return report_error("Could not prepare the installer environment");
    }
    if (create_temporary_script(source_fd, layout, &script_path) != 0) {
        return 1;
    }

    shell_argv = calloc((size_t)argc + 2U, sizeof(*shell_argv));
    if (shell_argv == NULL) {
        (void)unlink(script_path);
        free(script_path);
        errno = ENOMEM;
        return report_error("Could not allocate shell arguments");
    }
    shell_argv[0] = (char *)"/bin/sh";
    shell_argv[1] = script_path;
    for (index = 1U; index < (size_t)argc; ++index) {
        shell_argv[index + 1U] = argv[index];
    }
    shell_argv[(size_t)argc + 1U] = NULL;

    child = fork();
    if (child < 0) {
        int saved_errno = errno;
        free(shell_argv);
        (void)unlink(script_path);
        free(script_path);
        errno = saved_errno;
        return report_error("Could not start the installer interface");
    }
    if (child == 0) {
        execv("/bin/sh", shell_argv);
        perror("[error] Could not start the installer shell");
        _exit(127);
    }

    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);

    free(shell_argv);
    (void)unlink(script_path);
    free(script_path);
    if (waited < 0) {
        return report_error("Could not wait for the installer to finish");
    }
    if (WIFEXITED(status)) {
        result = WEXITSTATUS(status);
        return result;
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return 1;
}

int main(int argc, char **argv)
{
    int executable_fd;
    struct embedded_layout layout;
    int result;

    executable_fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (executable_fd < 0) {
        return report_error("Could not open the installer executable");
    }
    if (read_layout(executable_fd, &layout) != 0) {
        (void)close(executable_fd);
        return 1;
    }

    if (argc >= 2 && strcmp(argv[1], INTERNAL_EXTRACT_ARG) == 0) {
        if (argc != 3) {
            (void)close(executable_fd);
            return report_message("Internal archive extraction arguments are invalid.");
        }
        result = extract_archive(executable_fd, &layout, argv[2]);
        (void)close(executable_fd);
        return result;
    }

    result = run_embedded_script(executable_fd, &layout, argc, argv);
    (void)close(executable_fd);
    return result;
}
