// Испытываем именно ГОСТ в связке libcrypto + rtengine. Одноразовый ключ
// создаётся в памяти тестового процесса, PKCS#11 и личный токен не открываем.
// Это тест совместимости компонентов, а не независимая проверка УКЭП.
#define C_GetMechanismInfo FixtureMechanism
#define C_DigestInit FixtureInit
#define C_Digest FixtureDigest
#define C_DigestUpdate FixtureUpdate
#define C_DigestFinal FixtureFinal
#import "../App/Token.m"
#import "../App/Verification.m"

// Через функции приложения прогоняем и целый документ, и поток блоков.
// Здесь заменяем только API устройства. Поэтому можем проверить байты в
// CMS на Mac без токена. Реализацию самой rtpkcs11ecp проверяет Probe.
static EVP_MD_CTX *fixture;
CK_RV FixtureMechanism(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info) {
    info->flags = CKF_DIGEST;
    return type == CKM_GOSTR3411_12_256 ? CKR_OK : CKR_MECHANISM_INVALID;
}
CK_RV FixtureInit(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mechanism) {
    const EVP_MD *md = EVP_get_digestbynid(NID_id_GostR3411_2012_256);
    if (!mechanism->pParameter) return CKR_MECHANISM_PARAM_INVALID;
    return md && EVP_DigestInit_ex(fixture, md, NULL) == 1 ? CKR_OK : CKR_FUNCTION_FAILED;
}
CK_RV FixtureUpdate(CK_SESSION_HANDLE session, CK_BYTE_PTR data, CK_ULONG length) {
    return EVP_DigestUpdate(fixture, data, length) == 1 ? CKR_OK : CKR_FUNCTION_FAILED;
}
CK_RV FixtureFinal(CK_SESSION_HANDLE session, CK_BYTE_PTR digest, CK_ULONG_PTR count) {
    unsigned int n = 0;
    if (*count < 32) return CKR_BUFFER_TOO_SMALL;
    if (EVP_DigestFinal_ex(fixture, digest, &n) != 1) return CKR_FUNCTION_FAILED;
    *count = n;
    return CKR_OK;
}
CK_RV FixtureDigest(CK_SESSION_HANDLE session, CK_BYTE_PTR data, CK_ULONG length,
                    CK_BYTE_PTR digest, CK_ULONG_PTR count) {
    CK_RV rv = FixtureUpdate(session, data, length);
    return rv == CKR_OK ? FixtureFinal(session, digest, count) : rv;
}

static BOOL verify(NSData *file, NSData *signature, X509_STORE *trust) {
    const unsigned char *p = signature.bytes;
    CMS_ContentInfo *cms = d2i_CMS_ContentInfo(NULL, &p, (long)signature.length);
    BIO *in = file ? BIO_new_mem_buf(file.length ? file.bytes : "", (int)file.length) : NULL;
    BOOL ok = cms && CMS_is_detached(cms) == (file != nil) && (!file || in) && CMS_verify(cms, NULL, trust, in, NULL, CMS_BINARY | CMS_CADES) == 1;
    BIO_free(in);
    CMS_ContentInfo_free(cms);
    return ok;
}

static int check(NSString *path) {
    if (!StartCrypto()) return 1;
    ENGINE *engine = rt_eng_get0_engine();
    if (!engine)
        return 2;
    const EVP_MD *md = EVP_get_digestbynid(NID_id_GostR3411_2012_256);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(NID_id_GostR3410_2012_256, engine);
    EVP_PKEY *key = NULL;
    if (!ctx || !md || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_ctrl_str(ctx, "paramset", "A") <= 0 ||
        EVP_PKEY_keygen(ctx, &key) <= 0) return 3;
    EVP_PKEY_CTX_free(ctx);
    X509 *cert = X509_new();
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 5);
    X509_gmtime_adj(X509_getm_notBefore(cert), -60);
    // Сравниваем с исходным notAfter до округления для интерфейса.
    time_t expiry = time(NULL) + 3600;
    ASN1_TIME_set(X509_getm_notAfter(cert), expiry);
    X509_set_pubkey(cert, key);
    X509_NAME *subject = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, (const unsigned char *)"Podpis GOST", -1, -1, 0);
    X509_set_issuer_name(cert, subject);
    if (!X509_sign(cert, key, md)) return 4;

    NSMutableData *file = [NSMutableData dataWithContentsOfFile:path];
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int size;
    if (!file || !EVP_Digest(file.length ? file.bytes : "", file.length, hash, &size, md, NULL)) return 5;
    // Сравниваем с эталонным однократным вызовом. В CMS передаём
    // результат digestPDF, чтобы подмену или потерю байтов поймала проверка.
    unsigned char actual[32];
    SigningOperation *run = [[SigningOperation alloc] initWithBuffer:[NSMutableData data] usb:YES fastMode:YES];
    fixture = EVP_MD_CTX_new();
    if (!fixture) return 11;
    BOOL ok = digestPDF(1, 1, file, run, actual, NULL);
    EVP_MD_CTX_free(fixture);
    fixture = NULL;
    if (!ok || size != sizeof actual || memcmp(actual, hash, sizeof actual)) return 12;
    printf("ГОСТ на тестовой реализации, %lu байт\n", (unsigned long)file.length);
    // Один временный ключ для двух разных документов. Проверяем, что
    // новый CMS не содержит состояния предыдущего и подписи не переставлены.
    NSData *second = [@"Второй документ" dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char secondHash[EVP_MAX_MD_SIZE];
    if (!EVP_Digest(second.bytes, second.length, secondHash, &size, md, NULL)) return 23;
    NSArray *digests = @[[NSData dataWithBytes:actual length:sizeof actual],
                         [NSData dataWithBytes:secondHash length:size]];
    if (!signInOrder(digests, run, ^NSData *(NSData *digest) {
        return DetachedSignature(cert, key, md, digest.bytes, (unsigned int)digest.length);
    }, NULL)) return 24;
    if (run.detachedSignatures.count != 2) return 25;
    NSData *sig = run.detachedSignatures.firstObject;
    NSData *secondSignature = run.detachedSignatures.lastObject;
    EVP_PKEY_free(key);
    if (!sig) return 6;

    // Доверяем только нашему тестовому сертификату в памяти этого процесса.
    X509_STORE *store = X509_STORE_new();
    if (!store || !X509_STORE_add_cert(store, cert)) return 7;
    X509_free(cert);
    if (!verify(file, sig, store)) return 8;
    if (!verify(second, secondSignature, store) || !verify(nil, AttachedSignature(secondSignature, second), store)) return 26;
    if (verify(second, sig, store) || verify(file, secondSignature, store)) return 27;
    ERR_clear_error();
    // Повторяем путь из приложения на исходных данных, в том числе
    // нулевой длины. Сертификат одноразовый и не входит в цепочку ФНС.
    NSURL *folder = [NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES];
    Verification *report = [Verification verifyPDF:file signature:sig expected:nil
                                             trust:folder cache:folder error:NULL];
    if (!report || report.chainValid || report.embeddedContent) return 13;
    if (report.certificate.expiresAt.timeIntervalSince1970 != expiry) return 28;
    NSError *missing = nil;
    if ([Verification verifyPDF:nil signature:sig expected:nil trust:folder cache:folder error:&missing] ||
        missing.code != 2) return 15;
    // Вкладываем после освобождения ключа. Проверка OpenSSL с CMS_CADES
    // и проверка реальным кодом приложения должны пройти без внешнего файла.
    NSData *attached = AttachedSignature(sig, file);
    if (!attached || !verify(nil, attached, store)) return 16;
    Verification *single = [Verification verifyPDF:nil signature:attached expected:nil
                                              trust:folder cache:folder error:NULL];
    if (single.chainValid || ![single.embeddedContent isEqualToData:file]) return 17;
    if (![Verification verifyPDF:file signature:attached expected:report.certificate
                           trust:folder cache:folder error:NULL]) return 18;
    if ([Verification verifyPDF:file signature:attached expected:[Certificate new]
                          trust:folder cache:folder error:NULL]) return 19;
    // Оставляем правильную подпись и подменяем только eContent. Даже
    // наличие рядом правильного оригинала не должно скрыть эту подмену.
    NSMutableData *other = [file mutableCopy];
    [other appendBytes:"!" length:1];
    NSData *modified = AttachedSignature(sig, other);
    if (!modified || verify(nil, modified, store) ||
        [Verification verifyPDF:nil signature:modified expected:nil trust:folder cache:folder error:NULL] ||
        [Verification verifyPDF:file signature:modified expected:nil trust:folder cache:folder error:NULL]) return 20;
    if ([Verification verifyPDF:other signature:attached expected:nil trust:folder cache:folder error:NULL]) return 21;
    NSMutableData *trailing = [attached mutableCopy];
    [trailing appendBytes:"!" length:1];
    if ([Verification verifyPDF:nil signature:trailing expected:nil trust:folder cache:folder error:NULL]) return 22;
    [file appendBytes:" " length:1];
    if (verify(file, sig, store)) return 9;
    if ([Verification verifyPDF:file signature:sig expected:nil trust:folder cache:folder error:NULL]) return 14;
    X509_STORE_free(store);
    puts("ГОСТ 2012/256. Обе формы проверены, вложение совпало, подмена отклонена.");
    return 0;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc != 2) return 10;
        int code = check([NSString stringWithUTF8String:argv[1]]);
        if (code) ERR_print_errors_fp(stderr);
        return code;
    }
}
