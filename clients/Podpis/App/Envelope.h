#import <Foundation/Foundation.h>
#include <openssl/cms.h>

// Обёртку DER можно проверить на отдельной тестовой паре, не используя
// личный ключ и PIN владельца. В приложение никакой тестовый ключ не входит.
static NSData *DetachedSignature(X509 *cert, EVP_PKEY *key, const EVP_MD *algorithm,
                                 const unsigned char *digest, unsigned int length) {
    unsigned int flags = CMS_BINARY | CMS_DETACHED | CMS_NOSMIMECAP | CMS_CADES;
    CMS_ContentInfo *cms = CMS_sign(NULL, NULL, NULL, NULL, flags | CMS_PARTIAL);
    if (!cms) return nil;
    NSData *result = nil;
    // CMS_CADES добавляет привязку сертификата подписанта. Передаём уже
    // рассчитанный хеш документа, иначе получилась бы подпись хеша как файла.
    CMS_SignerInfo *signer = CMS_add1_signer(cms, cert, key, algorithm, flags);
    if (signer && CMS_final_digest(cms, digest, length, NULL, flags) == 1 &&
        CMS_is_detached(cms) && CMS_signed_get_attr_by_NID(
            signer, NID_id_smime_aa_signingCertificateV2, -1) >= 0) {
        unsigned char *bytes = NULL;
        int size = i2d_CMS_ContentInfo(cms, &bytes);
        if (size > 0) result = [NSData dataWithBytes:bytes length:(NSUInteger)size];
        OPENSSL_free(bytes);
    }
    CMS_ContentInfo_free(cms);
    return result;
}

// У обоих вариантов одинаковые подписанные атрибуты, в том числе хеш
// неизменённого документа. После закрытия сеанса добавляем этот документ
// в eContent уже созданного SignedData. Снова вызывать CMS_final или
// подписывать контейнер нельзя. На выходе приложение проверит весь DER.
static NSData *AttachedSignature(NSData *signature, NSData *file) {
    // ASN1_OCTET_STRING_set принимает длину как int.
    if (file.length > INT_MAX) return nil;
    const unsigned char *p = signature.bytes;
    CMS_ContentInfo *cms = d2i_CMS_ContentInfo(NULL, &p, (long)signature.length);
    if (!cms) return nil;
    @try {
        if (CMS_is_detached(cms) != 1 || CMS_set_detached(cms, 0) != 1) return nil;
        ASN1_OCTET_STRING **content = CMS_get0_content(cms);
        // Присутствующее поле длины 0 означает пустой документ. При
        // отсутствующем поле получатель будет ждать отдельный оригинал.
        if (!content || !*content ||
            !ASN1_OCTET_STRING_set(*content, file.length ? file.bytes : "", (int)file.length)) return nil;
        unsigned char *der = NULL;
        int length = i2d_CMS_ContentInfo(cms, &der);
        if (length <= 0) {
            OPENSSL_free(der);
            return nil;
        }
        // Для большого оригинала не делаем ещё одну полную копию DER.
        return [[NSData alloc] initWithBytesNoCopy:der length:(NSUInteger)length
                               deallocator:^(void *bytes, NSUInteger size) { OPENSSL_free(bytes); }];
    } @finally {
        CMS_ContentInfo_free(cms);
    }
}
