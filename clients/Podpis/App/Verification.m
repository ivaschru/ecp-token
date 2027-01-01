#import "Token.h"
#include <openssl/cms.h>
#include <openssl/ess.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

// Инициализируем лишь алгоритмы OpenSSL/rtengine. Все обращения, включая
// обновление списков, упорядочены одной очередью в Main.swift.
extern BOOL StartCrypto(void);
@interface Certificate (FromDER)
- (instancetype)initWithDER:(NSData *)der;
@end

static id failure(NSError **error, NSString *text) {
    if (error) *error = [NSError errorWithDomain:@"Podpis.Verification" code:1
                           userInfo:@{NSLocalizedDescriptionKey:text}];
    return nil;
}

static NSDate *utcDate(const ASN1_TIME *t) {
    struct tm value = {0};
    if (!t || !ASN1_TIME_to_tm(t, &value)) return nil;
    return [NSDate dateWithTimeIntervalSince1970:timegm(&value)];
}

static X509 *authority(NSURL *directory, NSString *name) {
    NSURL *url = [directory URLByAppendingPathComponent:[name stringByAppendingPathExtension:@"crt"]];
    NSData *data = [NSData dataWithContentsOfURL:url];
    const unsigned char *p = data.bytes;
    return p ? d2i_X509(NULL, &p, (long)data.length) : NULL;
}

// Ни сертификаты, ни адреса загрузок из чужого CMS не попадают в хранилище
// доверия. В составе этой версии проверяется путь ФНС 2025 → Минцифры 2022.
// Отдельный проход без CRL нужен, чтобы отличать отсутствие свежих списков
// от неподтверждённой цепочки. Проверяем на текущую дату, не на signingTime.
static int checkPath(X509 *leaf, X509 *fns, X509 *root, X509_CRL *list, X509_CRL *parent) {
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    STACK_OF(X509) *issuers = sk_X509_new_null();
    int result = X509_V_ERR_UNSPECIFIED;
    BOOL ready = store && ctx && issuers && root && fns &&
                 X509_STORE_add_cert(store, root) && sk_X509_push(issuers, fns);
    if (ready && list && parent) {
        ready = X509_STORE_add_crl(store, list) && X509_STORE_add_crl(store, parent) &&
                X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);
    }
    if (ready && X509_STORE_CTX_init(ctx, store, leaf, issuers)) {
        int valid = X509_verify_cert(ctx);
        if (valid == 1) result = X509_V_OK;
        else if (valid == 0) result = X509_STORE_CTX_get_error(ctx);
    }
    X509_STORE_CTX_free(ctx);
    sk_X509_free(issuers);
    X509_STORE_free(store);
    return result;
}

// Принимаем лишь полные подписанные списки конкретного издателя. Кэш может
// пережить обновление приложения, поэтому сверяем подпись и сроки и при чтении.
static X509_CRL *checkedList(NSData *data, X509 *issuer) {
    const unsigned char *p = data.bytes;
    if (!issuer || !data.length) return NULL;
    X509_CRL *list = d2i_X509_CRL(NULL, &p, (long)data.length);
    if (!list) return NULL;
    if (p != (const unsigned char *)data.bytes + data.length ||
        X509_NAME_cmp(X509_get_subject_name(issuer), X509_CRL_get_issuer(list)) ||
        X509_CRL_get_ext_by_NID(list, NID_delta_crl, -1) >= 0 ||
        X509_CRL_get_ext_by_NID(list, NID_issuing_distribution_point, -1) >= 0 ||
        X509_cmp_current_time(X509_CRL_get0_lastUpdate(list)) >= 0 ||
        !X509_CRL_get0_nextUpdate(list) ||
        X509_cmp_current_time(X509_CRL_get0_nextUpdate(list)) <= 0 ||
        X509_CRL_verify(list, X509_get0_pubkey(issuer)) != 1) {
        X509_CRL_free(list);
        return NULL;
    }
    return list;
}

static NSURL *listURL(NSURL *dir, NSString *name) {
    return [dir URLByAppendingPathComponent:[name stringByAppendingPathExtension:@"crl"]];
}

static X509_CRL *latest(NSURL *bundle, NSURL *cache, NSString *name, X509 *issuer) {
    X509_CRL *current = NULL;
    for (NSURL *dir in @[bundle, cache]) {
        @autoreleasepool {
            NSData *data = [NSData dataWithContentsOfURL:listURL(dir, name)
                                                  options:NSDataReadingMappedIfSafe error:NULL];
            X509_CRL *candidate = checkedList(data, issuer);
            if (!candidate) continue;
            if (!current || ASN1_TIME_compare(X509_CRL_get0_lastUpdate(candidate),
                                               X509_CRL_get0_lastUpdate(current)) == 1) {
                X509_CRL_free(current);
                current = candidate;
            } else X509_CRL_free(candidate);
        }
    }
    return current;
}

@implementation Verification
#if TARGET_OS_OSX
+ (NSDate *)listsValidUntilWithTrust:(NSURL *)trust cache:(NSURL *)cache {
    // Используем тот же отбор, что и при проверке подписи. Дата изменения
    // файла в Finder не подтверждает ни подлинность, ни срок действия списка.
    if (!StartCrypto()) return nil;
    NSDate *until = nil;
    for (NSString *issuer in @[@"fns", @"root"]) {
        X509 *ca = authority(trust, issuer);
        X509_CRL *list = latest(trust, cache, issuer, ca);
        NSDate *end = list ? utcDate(X509_CRL_get0_nextUpdate(list)) : nil;
        X509_CRL_free(list);
        X509_free(ca);
        if (!end) return nil;
        until = until ? [until earlierDate:end] : end;
    }
    return until;
}
#endif

+ (BOOL)installList:(NSData *)data issuer:(NSString *)issuer trust:(NSURL *)trust
              cache:(NSURL *)cache error:(NSError **)error {
    if (!StartCrypto() || ![@[@"fns", @"root"] containsObject:issuer]) {
        failure(error, NSLocalizedString(@"Не удалось выбрать издателя списка.", nil));
        return NO;
    }
    X509 *ca = authority(trust, issuer);
    X509_CRL *list = checkedList(data, ca);
    if (!list) {
        X509_free(ca);
        failure(error, NSLocalizedString(@"Не удалось подтвердить подпись или срок списка отзыва. Прежние данные сохранены.", nil));
        return NO;
    }
    X509_CRL *old = latest(trust, cache, issuer, ca);
    BOOL newer = !old || ASN1_TIME_compare(X509_CRL_get0_lastUpdate(list),
                                             X509_CRL_get0_lastUpdate(old)) == 1;
    X509_CRL_free(old);
    X509_CRL_free(list);
    X509_free(ca);
    if (!newer) return YES;
    return [NSFileManager.defaultManager createDirectoryAtURL:cache withIntermediateDirectories:YES
                                                   attributes:nil error:error] &&
           [data writeToURL:listURL(cache, issuer) options:NSDataWritingAtomic error:error];
}

// CMS_verify здесь проверяет математику и исходные байты. Доверие проверяем
// отдельно: файл с неизвестным УЦ может быть целым, а сертификат – истёкшим.
// ESS связывает подписанные атрибуты именно с этим сертификатом владельца.
static BOOL binding(CMS_SignerInfo *info, STACK_OF(X509) *signers) {
    int nid = NID_id_smime_aa_signingCertificateV2;
    int index = CMS_signed_get_attr_by_NID(info, nid, -1);
    if (index < 0 || CMS_signed_get_attr_by_NID(info, nid, index) >= 0) return NO;
    X509_ATTRIBUTE *attr = CMS_signed_get_attr(info, index);
    if (!attr || X509_ATTRIBUTE_count(attr) != 1) return NO;
    ASN1_STRING *raw = X509_ATTRIBUTE_get0_data(attr, 0, V_ASN1_SEQUENCE, NULL);
    if (!raw) return NO;
    const unsigned char *begin = ASN1_STRING_get0_data(raw), *p = begin;
    int size = ASN1_STRING_length(raw);
    ESS_SIGNING_CERT_V2 *ess = d2i_ESS_SIGNING_CERT_V2(NULL, &p, size);
    BOOL ok = ess && p == begin + size && OSSL_ESS_check_signing_certs(NULL, ess, signers, 1) == 1;
    ESS_SIGNING_CERT_V2_free(ess);
    return ok;
}

+ (instancetype)verifyPDF:(NSData *)pdf signature:(NSData *)signature expected:(Certificate *)expected
                    trust:(NSURL *)trust cache:(NSURL *)cache error:(NSError **)error {
    if (!StartCrypto()) return failure(error, NSLocalizedString(@"Не удалось загрузить алгоритмы ГОСТ.", nil));
    // BIO_new_mem_buf принимает знаковый int. Нельзя молча проверить префикс.
    if (pdf.length > INT_MAX) return failure(error, NSLocalizedString(@"Файл слишком велик для проверки целиком.", nil));
    if (!signature.length) return failure(error, NSLocalizedString(@"Файл подписи пуст.", nil));
    ERR_clear_error();
    const unsigned char *p = signature.bytes;
    CMS_ContentInfo *cms = d2i_CMS_ContentInfo(NULL, &p, (long)signature.length);
    BIO *input = NULL;
    STACK_OF(X509) *signers = NULL;
    @try {
        if (!cms || p != (const unsigned char *)signature.bytes + signature.length ||
            OBJ_obj2nid(CMS_get0_type(cms)) != NID_pkcs7_signed)
            return failure(error, NSLocalizedString(@"Выберите подпись .sig в формате CMS (DER).", nil));
        STACK_OF(CMS_SignerInfo) *infos = CMS_get0_SignerInfos(cms);
        if (sk_CMS_SignerInfo_num(infos) != 1)
            return failure(error, NSLocalizedString(@"Эта версия проверяет файлы с одной подписью.", nil));
        CMS_SignerInfo *info = sk_CMS_SignerInfo_value(infos, 0);
        X509_ALGOR *digest = NULL;
        CMS_SignerInfo_get0_algs(info, NULL, NULL, &digest, NULL);
        if (!digest || OBJ_obj2nid(digest->algorithm) != NID_id_GostR3411_2012_256)
            return failure(error, NSLocalizedString(@"Поддерживается ГОСТ 2012 с хешем 256 бит.", nil));
        // Тип определяем только по структуре SignedData. Для контейнера
        // CMS_verify обязан прочитать вложение самостоятельно. Внешний BIO
        // мог бы заменить его при проверке и скрыть подмену внутри .sig.
        int detached = CMS_is_detached(cms);
        if (detached == 1) {
            if (!pdf) {
                // Одиночная отсоединённая подпись – промежуточный выбор,
                // пользователю ещё нужно указать оригинал, возможно пустой.
                if (error) *error = [NSError errorWithDomain:@"Podpis.Verification" code:2
                    userInfo:@{NSLocalizedDescriptionKey:NSLocalizedString(@"Для этой подписи выберите исходный файл.", nil)}];
                return nil;
            }
            input = BIO_new_mem_buf(pdf.length ? pdf.bytes : "", (int)pdf.length);
            if (!input) return failure(error, NSLocalizedString(@"Не удалось прочитать исходный файл.", nil));
        } else if (detached != 0) {
            return failure(error, NSLocalizedString(@"Не удалось определить формат подписи.", nil));
        }
        if (CMS_verify(cms, NULL, NULL, input, NULL, CMS_BINARY | CMS_NO_SIGNER_CERT_VERIFY) != 1)
            return failure(error, detached ? NSLocalizedString(@"Подпись не подтверждена. Проверьте, что выбраны исходный файл и его подпись без изменений.", nil)
                                           : NSLocalizedString(@"Подпись не подтверждена. Вложенный файл или подпись повреждены.", nil));
        signers = CMS_get0_signers(cms);
        if (sk_X509_num(signers) != 1 || !binding(info, signers))
            return failure(error, NSLocalizedString(@"Не удалось подтвердить привязку сертификата signingCertificateV2.", nil));
        X509 *leaf = sk_X509_value(signers, 0);
        unsigned char *bytes = NULL;
        int length = i2d_X509(leaf, &bytes);
        NSData *der = length > 0 ? [NSData dataWithBytes:bytes length:length] : nil;
        OPENSSL_free(bytes);
        if (expected && ![expected.der isEqualToData:der])
            return failure(error, NSLocalizedString(@"В подписи другой сертификат. Экспорт остановлен.", nil));
        Certificate *cert = der ? [[Certificate alloc] initWithDER:der] : nil;
        if (!cert) return failure(error, NSLocalizedString(@"Сертификат не подходит для подписи ГОСТ 2012/256.", nil));
        Verification *report = [Verification new];
        report->_certificate = cert;
        if (!detached) {
            // После освобождения cms указатель на eContent станет недействителен.
            // Если оригинал тоже предоставлен (в частности при самопроверке),
            // сравниваем байты и оставляем только один снимок в памяти.
            ASN1_OCTET_STRING **content = CMS_get0_content(cms);
            if (!content || !*content) return failure(error, NSLocalizedString(@"Не удалось извлечь вложенный файл.", nil));
            const unsigned char *data = ASN1_STRING_get0_data(*content);
            NSUInteger count = (NSUInteger)ASN1_STRING_length(*content);
            if (pdf && (pdf.length != count || (count && memcmp(pdf.bytes, data, count) != 0)))
                return failure(error, NSLocalizedString(@"Вложенный файл отличается от выбранного оригинала.", nil));
            report->_embeddedContent = pdf ?: [NSData dataWithBytes:data length:count];
        }
        // Время устанавливает автор. Оно не заменяет доверенную метку TSA.
        int i = CMS_signed_get_attr_by_NID(info, NID_pkcs9_signingTime, -1);
        if (i >= 0) {
            X509_ATTRIBUTE *a = CMS_signed_get_attr(info, i);
            ASN1_TYPE *v = X509_ATTRIBUTE_get0_type(a, 0);
            if (v && (v->type == V_ASN1_UTCTIME || v->type == V_ASN1_GENERALIZEDTIME))
                report->_declaredTime = utcDate(v->value.asn1_string);
        }
        X509 *fns = authority(trust, @"fns"), *root = authority(trust, @"root");
        report->_chainValid = checkPath(leaf, fns, root, NULL, NULL) == X509_V_OK;
        if (report.chainValid) {
            X509_CRL *list = latest(trust, cache, @"fns", fns);
            X509_CRL *parent = latest(trust, cache, @"root", root);
            if (list && parent) {
                int code = checkPath(leaf, fns, root, list, parent);
                report->_revoked = code == X509_V_ERR_CERT_REVOKED;
                report->_listsChecked = code == X509_V_OK || report.revoked;
                report->_listDate = utcDate(X509_CRL_get0_lastUpdate(list));
                report->_listsUntil = [utcDate(X509_CRL_get0_nextUpdate(list))
                    earlierDate:utcDate(X509_CRL_get0_nextUpdate(parent))];
            }
            X509_CRL_free(list);
            X509_CRL_free(parent);
        }
        X509_free(fns);
        X509_free(root);
        return report;
    } @finally {
        sk_X509_free(signers);
        BIO_free(input);
        CMS_ContentInfo_free(cms);
        ERR_clear_error();
    }
}
@end
