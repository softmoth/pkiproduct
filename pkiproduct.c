#include <libssh/libssh.h>

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    int rc = ssh_init();
    printf("ssh_init: %d\n", rc);

    ssh_key key;

    char *sets[] = {
        /* One string per character in phrase. For example:
         "Pp",
         "Aa4",
         "Ss$",
         "Ss$",
         "\f_-",   // \f character is "empty", removed from result
         "Ww",
         "oo0",
         "r",
         "Dd",
         "\f!.",
         "\f!"
         */
#include "phrase_options.txt"
    };

#ifndef KEYFILE
# error Please #define KEYFILE "/path/to/your/ssh/key" in phrase_options.txt
#endif

    unsigned char nsets = sizeof(sets) / sizeof(sets[0]);
    unsigned char *lens = malloc(sizeof(unsigned char) * nsets);
    unsigned char *state = malloc(sizeof(unsigned char) * nsets);
    if (!lens || !state) {
        exit(99);
    }
    uint32_t possible = 1;
    for (int i = 0; i < nsets; ++i) {
        lens[i] = strlen(sets[i]);
        possible *= lens[i];
        state[i] = 0;
        /* printf("i: %d, len: %d\n", i, lens[i]); */
    }
    fprintf(stderr, "Checking up to %u phrases (%d letters long)\n", possible, nsets);

    char *buf = malloc(nsets + 1);
    if (!buf) {
        exit(99);
    }

    uint32_t count = 0;
    for (;;) {
        unsigned char n = nsets;
        if ((++count & 0xff) == 0) {
            fprintf(stderr, ".%u\n", count);
        }

        char *p = buf;
        for (unsigned char i = 0; i < nsets; ++i) {
            char c = sets[i][state[i]];
            if (c != '\f') {
                *(p++) = c;
            }
        }
        *p = '\0';
        fprintf(stderr, "\"%s\"\n", buf);


        int rc = ssh_pki_import_privkey_file(
                KEYFILE,
                buf,
                NULL,
                NULL,
                &key
                );

        /* Key was only allocated if import was successful */
        if (rc == 0) {
            ssh_key_free(key);
            fprintf(stdout, "Success: \"%s\" (try #%d)\n", buf, count);
            break;
        }


        state[n-1] += 1;

        while (state[n-1] == lens[n-1]) {
            state[n-1] = 0;
            if (--n == 0) {
                /* No further alternatives to try */
                goto end_loop;
            }
            state[n-1] += 1;
        }
    }
end_loop:

    free(buf);
    free(state);
    free(lens);

    fprintf(stderr, "Stopped after %d tries\n", count);

    rc = ssh_finalize();
    exit(EXIT_SUCCESS);
}
