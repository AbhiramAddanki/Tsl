#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define PORT 4443
#define BUFFER_SIZE 1024

int main(void)
{
    int server_fd, client_fd;
    int opt = 1;
    struct sockaddr_in addr;
    SSL_CTX *ctx;
    SSL *ssl;
    char buffer[BUFFER_SIZE];
    int n;

    /* Create a TLS server context. */
    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    /* Allow TLS 1.2 and newer. */
    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }

    /* Load the server certificate and its matching private key. */
    if (SSL_CTX_use_certificate_file(ctx, "server.crt", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, "server.key", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }

    /* Create and prepare the TCP listening socket. */
    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("socket");
        SSL_CTX_free(ctx);
        return 1;
    }

    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(server_fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    if (listen(server_fd, 5) < 0) {
        perror("listen");
        close(server_fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    printf("TLS server listening on port %d...\n", PORT);

    /* Accept one TCP client for this demonstration. */
    client_fd = accept(server_fd, NULL, NULL);
    if (client_fd < 0) {
        perror("accept");
        close(server_fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    /* Attach TLS to the accepted TCP socket and perform the handshake. */
    ssl = SSL_new(ctx);
    if (ssl == NULL || SSL_set_fd(ssl, client_fd) != 1) {
        ERR_print_errors_fp(stderr);
        if (ssl != NULL)
            SSL_free(ssl);
        close(client_fd);
        close(server_fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    if (SSL_accept(ssl) != 1) {
        fprintf(stderr, "TLS handshake failed:\n");
        ERR_print_errors_fp(stderr);
    } else {
        printf("TLS handshake successful.\n");
        printf("Negotiated TLS version: %s\n", SSL_get_version(ssl));
        printf("Cipher: %s\n", SSL_get_cipher(ssl));

        /* SSL_read returns application data after TLS decrypts it. */
        n = SSL_read(ssl, buffer, sizeof(buffer) - 1);
        if (n > 0) {
            buffer[n] = '\0';
            printf("Decrypted client message: %s\n", buffer);

            const char reply[] = "Hello client! Secure response from server.";
            if (SSL_write(ssl, reply, (int)strlen(reply)) <= 0)
                ERR_print_errors_fp(stderr);
        } else {
            fprintf(stderr, "No application data received.\n");
            ERR_print_errors_fp(stderr);
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(client_fd);
    close(server_fd);
    SSL_CTX_free(ctx);
    return 0;
}
