// Утилита для App Review, в сборке iOS отсутствует. Запускается из пустой
// временной папки. Подписывает только встроенную строку без входных файлов.
// Не открываем устройства, хранилище ключей или пользовательские документы.
#import "../App/Token.m"
#import "../App/Verification.m"

static int sample(void) {
    if (!StartCrypto()) return 1;
    ENGINE *engine = rt_eng_get0_engine();
    const EVP_MD *md = EVP_get_digestbynid(NID_id_GostR3411_2012_256);
    if (!engine || !md) return 2;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(NID_id_GostR3410_2012_256, engine);
    EVP_PKEY *key = NULL;
    X509 *cert = X509_new();
    NSData *file = [@"Sample for App Review. Revision 1.\n" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *changed = [@"Sample for App Review. Revision 2.\n" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sig = nil;
    @try {
        // Сертификат служит только для проверки соответствия подписи байтам.
        // Не добавляем его в доверенные и не передаём закрытый ключ на диск.
        if (!ctx || !cert || EVP_PKEY_keygen_init(ctx) <= 0 ||
            EVP_PKEY_CTX_ctrl_str(ctx, "paramset", "A") <= 0 ||
            EVP_PKEY_keygen(ctx, &key) <= 0) return 3;
        X509_NAME *subject = X509_get_subject_name(cert);
        if (!subject || !X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
            (const unsigned char *)"App Review Sample", -1, -1, 0) ||
            !X509_set_version(cert, 2) || !ASN1_INTEGER_set(X509_get_serialNumber(cert), 21) ||
            !X509_gmtime_adj(X509_getm_notBefore(cert), -60) ||
            !X509_gmtime_adj(X509_getm_notAfter(cert), 365L * 86400) ||
            !X509_set_pubkey(cert, key) || !X509_set_issuer_name(cert, subject) ||
            X509_sign(cert, key, md) <= 0) return 4;
        unsigned char hash[EVP_MAX_MD_SIZE];
        unsigned int length = 0;
        if (!EVP_Digest(file.bytes, file.length, hash, &length, md, NULL)) return 5;
        sig = DetachedSignature(cert, key, md, hash, length);
    } @finally {
        X509_free(cert);
        EVP_PKEY_free(key);
        EVP_PKEY_CTX_free(ctx);
    }
    if (!sig) return 6;
    NSData *single = AttachedSignature(sig, file);
    if (!single) return 7;
    // Проверяем обе формы тем же кодом, что использует приложение. Приложение
    // должно принять оригинал, отклонить замену и не дать сертификату доверия.
    NSURL *empty = [NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES];
    empty = [empty URLByAppendingPathComponent:NSUUID.UUID.UUIDString isDirectory:YES];
    Verification *pair = [Verification verifyPDF:file signature:sig expected:nil
                                           trust:empty cache:empty error:NULL];
    Verification *embedded = [Verification verifyPDF:nil signature:single expected:pair.certificate
                                               trust:empty cache:empty error:NULL];
    if (!pair || pair.chainValid || pair.embeddedContent || embedded.chainValid ||
        ![embedded.embeddedContent isEqualToData:file] ||
        [Verification verifyPDF:changed signature:sig expected:nil trust:empty cache:empty error:NULL])
        return 8;
    // Не перезаписываем предыдущий комплект. При повторном запуске получается
    // другой одноразовый ключ, поэтому старые и новые файлы нельзя смешивать.
    NSDictionary *files = @{@"Original.txt":file, @"Changed.txt":changed,
                            @"Original.txt.sig":sig, @"Attached.txt.sig":single};
    for (NSString *name in files)
        if (![files[name] writeToFile:name options:NSDataWritingWithoutOverwriting error:NULL]) return 9;
    return 0;
}

int main(void) {
    @autoreleasepool { return sample(); }
}
