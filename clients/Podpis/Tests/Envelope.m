// Локальный тест упаковки с одноразовым ключом. Разделяет ошибки CMS и NFC.
// Выдаёт только DER-подпись и открытый тестовый сертификат в каталог теста.
#import "../App/Envelope.h"
#include <openssl/err.h>
#include <openssl/pem.h>
int main(int argc, char *argv[]) {
    @autoreleasepool {
        if (argc != 2) return 1;
        EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
        X509 *cert = X509_new();
        if (!key || !cert) return 2;
        X509_set_version(cert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
        X509_gmtime_adj(X509_getm_notBefore(cert), -60);
        X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
        X509_set_pubkey(cert, key);
        X509_NAME *subject = X509_get_subject_name(cert);
        X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, (const unsigned char *)"Podpis test", -1, -1, 0);
        X509_set_issuer_name(cert, subject);
        if (!X509_sign(cert, key, EVP_sha256())) return 3;
        NSData *pdf = [NSData dataWithContentsOfFile:[NSString stringWithUTF8String:argv[1]]];
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int size;
        if (!pdf || EVP_Digest(pdf.bytes, pdf.length, digest, &size, EVP_sha256(), NULL) != 1) return 4;
        NSData *sig = DetachedSignature(cert, key, EVP_sha256(), digest, size);
        EVP_PKEY_free(key);
        if (![sig writeToFile:@"test.pdf.sig" atomically:YES]) { ERR_print_errors_fp(stderr); return 5; }
        NSData *attached = AttachedSignature(sig, pdf);
        if (![attached writeToFile:@"attached.sig" atomically:YES]) { ERR_print_errors_fp(stderr); return 7; }
        FILE *out = fopen("cert.pem", "w");
        if (!out || !PEM_write_X509(out, cert)) return 6;
        fclose(out);
        X509_free(cert);
    }
}
