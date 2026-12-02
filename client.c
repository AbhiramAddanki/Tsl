#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define SERVER_IP "127.0.0.1"
#define SERVER_NAME "localhost"
#define PORT 4443
#define BUFFER_SIZE 1024

int main(void)
{
    int sock;
    struct sockaddr_in addr;
    SSL_CTX *ctx;
    SSL *ssl;
    char buffer[BUFFER_SIZE];
    int n;

    /* Create a TLS client context. */
    ctx = SSL_CTX_new(TLS_client_method());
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

    /* Trust the demonstration server certificate. */
    if (SSL_CTX_load_verify_locations(ctx, "server.crt", NULL) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    /* Create the TCP socket and connect to the server. */
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        perror("socket");
        SSL_CTX_free(ctx);
        return 1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);

    if (inet_pton(AF_INET, SERVER_IP, &addr.sin_addr) != 1) {
        fprintf(stderr, "Invalid server IP address.\n");
        close(sock);
        SSL_CTX_free(ctx);
        return 1;
    }

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        close(sock);
        SSL_CTX_free(ctx);
        return 1;
    }

    /* Create a TLS connection over the connected TCP socket. */
    ssl = SSL_new(ctx);
    if (ssl == NULL || SSL_set_fd(ssl, sock) != 1) {
        ERR_print_errors_fp(stderr);
        if (ssl != NULL)
            SSL_free(ssl);
        close(sock);
        SSL_CTX_free(ctx);
        return 1;
    }

    /* Verify that the certificate is for 'localhost'. */
    if (SSL_set_tlsext_host_name(ssl, SERVER_NAME) != 1 ||
        SSL_set1_host(ssl, SERVER_NAME) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        close(sock);
        SSL_CTX_free(ctx);
        return 1;
    }

    /* Perform the TLS handshake and verify the server certificate. */
    if (SSL_connect(ssl) != 1) {
        fprintf(stderr, "TLS handshake or certificate verification failed:\n");
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        close(sock);
        SSL_CTX_free(ctx);
        return 1;
    }

    printf("TLS handshake successful.\n");
    printf("Negotiated TLS version: %s\n", SSL_get_version(ssl));
    printf("Cipher: %s\n", SSL_get_cipher(ssl));

    /* Send application data; TLS encrypts it before sending. */
    const char message[] = "Hello server! This is a secure message.";
    if (SSL_write(ssl, message, (int)strlen(message)) <= 0) {
        ERR_print_errors_fp(stderr);
    } else {
        printf("Sent message securely.\n");

        /* SSL_read returns the server's decrypted application data. */
        n = SSL_read(ssl, buffer, sizeof(buffer) - 1);
        if (n > 0) {
            buffer[n] = '\0';
            printf("Server response: %s\n", buffer);
        } else {
            fprintf(stderr, "No response received.\n");
            ERR_print_errors_fp(stderr);
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sock);
    SSL_CTX_free(ctx);
    return 0;
}
