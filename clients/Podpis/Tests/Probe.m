// Только macOS. Проверяет настоящую rtpkcs11ecp на синтетических данных.
// Не вызывает C_Login, не пишет объекты и не создаёт подпись. Номера
// устройств, атрибуты владельца и значения хешей в вывод не попадают.
#import "../App/Token.m"

static BOOL compareDigest(CK_SLOT_ID slot, NSData *data, BOOL fast) {
    CK_SESSION_HANDLE session;
    // Отдельный сеанс на пробу позволяет завершить незаконченный Digest
    // при отказе SDK. Флаги соответствуют двум режимам Token.sign на iOS.
    CK_FLAGS flags = CKF_SERIAL_SESSION | (fast ? CKF_RW_SESSION : 0);
    CK_RV rv = C_OpenSession(slot, flags, NULL, NULL, &session);
    if (rv != CKR_OK) {
        printf("C_OpenSession fast=%d rv=0x%08lX\n", fast, (unsigned long)rv);
        return NO;
    }
    NSError *error = nil;
    SigningOperation *operation = [[SigningOperation alloc] initWithBuffer:[NSMutableData data]
                                                                       usb:YES fastMode:fast];
    unsigned char digest[32], reference[EVP_MAX_MD_SIZE];
    unsigned int size = 0;
    NSTimeInterval start = NSProcessInfo.processInfo.systemUptime;
    BOOL ok = digestPDF(slot, session, data, operation, digest, &error);
    NSTimeInterval elapsed = NSProcessInfo.processInfo.systemUptime - start;
    C_CloseSession(session);
    if (error) puts(error.localizedDescription.UTF8String);
    // Эталон вычисляем после замера, целиком, через другой API.
    const EVP_MD *md = EVP_get_digestbynid(NID_id_GostR3411_2012_256);
    BOOL same = ok && md && EVP_Digest(data.length ? data.bytes : "", data.length,
                                       reference, &size, md, NULL) == 1
                       && size == sizeof digest && !memcmp(digest, reference, size);
    printf("fast=%d bytes=%lu seconds=%.4f matches_rtengine=%d\n",
           fast, (unsigned long)data.length, elapsed, same);
    return same;
}

static int probe(void) {
    CK_SLOT_ID slot;
    CK_ULONG count = 0;
    CK_RV rv = C_GetSlotList(CK_TRUE, NULL, &count);
    printf("slots=%lu rv=%lu\n", (unsigned long)count, (unsigned long)rv);
    if (rv != CKR_OK || count != 1 ||
        C_GetSlotList(CK_TRUE, &slot, &count) != CKR_OK || count != 1) return 2;
    CK_SESSION_HANDLE session;
    if (C_OpenSession(slot, CKF_SERIAL_SESSION, NULL, NULL, &session) != CKR_OK) return 3;
    NSError *error = nil;
    NSArray *found = process(slot, session, nil, nil, nil, &error);
    printf("certificates=%lu current=%d nfc_now=%d\n", (unsigned long)found.count,
           [(Certificate *)found.firstObject current], matchesSession(session, NO));
    if (error) puts(error.localizedDescription.UTF8String);
    C_CloseSession(session);

    // Сначала сравниваем одинаковое короткое сообщение в обоих режимах.
    // Большой поток запускаем только по запросу, чтобы проверить скорость
    // без непреднамеренного долгого ожидания на конкретном устройстве.
    NSData *sample = [@"PDF test 25" dataUsingEncoding:NSUTF8StringEncoding];
    BOOL hw = compareDigest(slot, sample, NO);
    if (!compareDigest(slot, sample, YES) || !compareDigest(slot, [NSData data], YES)) return 5;
    BOOL large = [NSProcessInfo.processInfo.arguments containsObject:@"--large"];
    NSMutableData *stream = [NSMutableData dataWithLength:large ? 15 * 1024 * 1024 : 262144 + 17];
    uint8_t *p = stream.mutableBytes;
    for (NSUInteger i = 0; i < stream.length; ++i) p[i] = (uint8_t)(i % 251);
    if (!compareDigest(slot, stream, YES)) return 6;
    return hw && found.count ? 0 : 4;
}

int main(void) {
    @autoreleasepool {
        if (!initializeLibraries()) return 1;
        int result = probe();
        C_Finalize(NULL);
        return result;
    }
}
