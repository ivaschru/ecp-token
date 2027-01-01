// Имитируем только участок до авторизации. Макросы привязывают вызовы
// signFiles к локальным функциям во время компиляции. Тест не открывает
// сеанс с оборудованием, не получает PIN владельца и не создаёт подпись.
#define C_GetMechanismInfo TestMechanism
#define C_DigestInit TestDigestInit
#define C_Digest TestDigest
#define C_DigestUpdate TestUpdate
#define C_DigestFinal TestFinal
#define C_Login TestLogin
#import "../App/Token.m"
#include <assert.h>

@interface TestCertificate : Certificate
@end
@implementation TestCertificate
- (BOOL)current { return YES; }
@end

static CK_RV connection, response;
static unsigned attempts, updates, finals, cancelAfter, failAfter;
static NSUInteger received;
static NSData *original;
static SigningOperation *running;
static BOOL cancelAtFinal;
static unsigned inits, oneShots;
static CK_FLAGS capabilities = CKF_HW | CKF_DIGEST;
static BOOL shortDigest;
static CK_RV finalResult = CKR_OK;

CK_RV TestMechanism(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info) {
    assert(slot == 1 && type == CKM_GOSTR3411_2012_256);
    info->flags = capabilities;
    return CKR_OK;
}
CK_RV TestDigestInit(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mechanism) {
    // Оба режима используют один номер механизма. Только параметр
    // переключает реализацию. Флаг CKF_HW у слота не выбирает режим.
    assert(++inits == 1 && !attempts && session == 1);
    assert(mechanism->mechanism == CKM_GOSTR3411_2012_256);
    if (running.fastMode) {
        // Независимо декодируем ожидаемый идентификатор средствами OpenSSL.
        const unsigned char *p = mechanism->pParameter;
        assert(p && mechanism->ulParameterLen == 10);
        const unsigned char *end = p + mechanism->ulParameterLen;
        ASN1_OBJECT *oid = d2i_ASN1_OBJECT(NULL, &p, (long)mechanism->ulParameterLen);
        assert(oid && p == end && OBJ_obj2nid(oid) == NID_id_GostR3411_2012_256);
        ASN1_OBJECT_free(oid);
    } else {
        assert(!mechanism->pParameter && !mechanism->ulParameterLen);
    }
    return connection;
}
CK_RV TestDigest(CK_SESSION_HANDLE session, CK_BYTE_PTR data, CK_ULONG length,
                 CK_BYTE_PTR out, CK_ULONG_PTR size) {
    assert(!attempts && inits == 1 && session == 1 && data && *size == 32);
    assert(length == original.length && (!length || !memcmp(data, original.bytes, length)));
    oneShots++;
    memset(out, 0, *size);
    if (shortDigest) *size = 31;
    return CKR_OK;
}
// Проверяем не только объём, но и смещения переданных блоков. Нельзя
// повторить границу соседних фрагментов или потерять хвост документа.
CK_RV TestUpdate(CK_SESSION_HANDLE session, CK_BYTE_PTR bytes, CK_ULONG length) {
    assert(inits == 1 && !attempts && session == 1);
    assert(length && length <= (running.fastMode ? 262144 : 4096) && received + length <= original.length);
    assert(!memcmp(bytes, (const uint8_t *)original.bytes + received, length));
    assert(running.processed == received && running.stage == SigningStageHashing);
    ++updates;
    if (updates == failAfter) return CKR_DEVICE_REMOVED;
    received += length;
    if (updates == cancelAfter) {
        // Вызов с другого потока во время заблокированного SDK. Отмена
        // должна пройти без ожидания ответа от SDK и сразу стереть буфер.
        dispatch_sync(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
            assert([running cancel] && running.buffer.length == 0);
        });
    }
    return CKR_OK;
}

CK_RV TestFinal(CK_SESSION_HANDLE session, CK_BYTE_PTR out, CK_ULONG_PTR size) {
    assert(inits == 1 && !attempts && session == 1);
    assert(received == original.length && running.processed == received);
    assert(*size == 32 && running.stage == SigningStageFinalizing);
    ++finals;
    if (cancelAtFinal) assert([running cancel]);
    memset(out, 0, *size);
    if (shortDigest) *size = 31;
    return finalResult;
}

CK_RV TestLogin(CK_SESSION_HANDLE session, CK_USER_TYPE type, CK_UTF8CHAR_PTR pin, CK_ULONG size) {
    assert(type == CKU_USER && size == 4 && session == 1);
    assert(inits == 1 && oneShots + finals == 1 && !attempts);
    // После начала входа отмена уже не может обещать, что PIN не передан.
    assert(![running cancel] && running.stage == SigningStageLogin);
    attempts++;
    return response;
}

static void check(CK_RV digest, CK_RV login, unsigned expected, NSString *part) {
    original = [NSData data];
    attempts = inits = oneShots = finals = 0;
    connection = digest;
    response = login;
    NSMutableData *buffer = [NSMutableData dataWithLength:4];
    memset(buffer.mutableBytes, 0xa5, buffer.length);
    running = [[SigningOperation alloc] initWithBuffer:buffer usb:YES];
    NSError *error = nil;
    NSData *answer = signFiles(1, 1, @[[NSData data]], [TestCertificate new], [NSData data], 1,
                             running, &error);
    assert(!answer && attempts == expected && [error.localizedDescription containsString:part]);
    // После вызова C_Login буфер очищается сразу. При отказе до входа это
    // делает внешний finally в Token.sign независимо от места прерывания.
    if (attempts) assert(buffer.length == 0);
}

// Тест проходит реальную развилку signFiles. На успешном хеше имитируем
// ответ «неверный PIN», поэтому к настоящему ключу не обращаемся.
static void blocks(BOOL fast, BOOL usb, NSUInteger size, unsigned cancel, unsigned fail, BOOL end) {
    NSUInteger chunk = fast ? 262144 : 4096;
    BOOL stream = (usb || fast) && size > chunk;
    NSMutableData *pdf = [NSMutableData dataWithLength:size];
    for (NSUInteger i = 0; i < size; ++i) ((uint8_t *)pdf.mutableBytes)[i] = (uint8_t)(i % 251);
    original = pdf;
    attempts = updates = finals = inits = oneShots = 0;
    received = 0;
    connection = CKR_OK;
    response = CKR_PIN_INCORRECT;
    cancelAfter = cancel;
    failAfter = fail;
    cancelAtFinal = end;
    running = [[SigningOperation alloc] initWithBuffer:[NSMutableData dataWithLength:4] usb:usb fastMode:fast];
    NSError *error = nil;
    assert(!signFiles(1, 1, @[pdf], [TestCertificate new], [NSData data], 1, running, &error));
    assert(error && inits == 1 && oneShots == !stream);
    if (cancel || end) {
        assert(!attempts && running.stage == SigningStageCancelled);
        assert(running.buffer.length == 0 && finals == (end ? 1 : 0));
        assert([error.localizedDescription containsString:@"отменена"]);
        if (cancel) assert(updates == cancel);
    } else if (fail) {
        assert(updates == fail && !attempts && !finals);
        assert(running.processed == (fail - 1) * chunk);
        assert([error.localizedDescription containsString:@"C_DigestUpdate"]);
    } else {
        assert(attempts == 1 && running.processed == size);
        assert(updates == (stream ? (size + chunk - 1) / chunk : 0));
        assert(finals == stream);
    }
}

// Для отказа SDK запрещены повтор без OID, обход через EVP и отправка PIN.
static void rejected(BOOL fast, CK_FLAGS flags, CK_RV init, CK_RV finish, BOOL shortResult) {
    capabilities = flags;
    connection = init;
    finalResult = finish;
    shortDigest = shortResult;
    attempts = updates = finals = inits = oneShots = 0;
    received = cancelAfter = failAfter = 0;
    cancelAtFinal = NO;
    original = [NSMutableData dataWithLength:262145];
    running = [[SigningOperation alloc] initWithBuffer:[NSMutableData dataWithLength:4] usb:YES fastMode:fast];
    NSError *error = nil;
    assert(!signFiles(1, 1, @[original], [TestCertificate new], [NSData data], 1, running, &error));
    assert(!attempts && !oneShots && error);
    assert(inits == !!((flags & CKF_DIGEST) && (fast || (flags & CKF_HW))));
    if (init != CKR_OK) assert(!updates && [error.localizedDescription containsString:@"C_DigestInit"]);
    if (finish != CKR_OK) assert(finals == 1 && [error.localizedDescription containsString:@"C_DigestFinal"]);
    if (shortResult) assert([error.localizedDescription containsString:@"длины"]);
    [running erase];
}

int main(void) {
    @autoreleasepool {
        check(CKR_DEVICE_REMOVED, CKR_PIN_INCORRECT, 0, @"хеш");
        check(CKR_OK, CKR_PIN_INCORRECT, 1, @"Неверный PIN");
        check(CKR_OK, CKR_PIN_LOCKED, 1, @"заблокирован");
        check(CKR_OK, CKR_DEVICE_REMOVED, 1, @"Не удалось");
        blocks(NO, YES, 4096, 0, 0, NO);
        blocks(NO, YES, 4097, 0, 0, NO);
        blocks(NO, YES, 1024 * 1024, 0, 0, NO);
        blocks(NO, YES, 5 * 1024 * 1024 + 17, 0, 0, NO);
        blocks(NO, YES, 1024 * 1024 + 7, 3, 0, NO);
        blocks(NO, YES, 1024 * 1024 + 7, 0, 7, NO);
        blocks(NO, YES, 1024 * 1024 + 7, 0, 0, YES);
        blocks(NO, NO, 4097, 0, 0, NO);
        for (unsigned usb = 0; usb < 2; ++usb) {
            blocks(YES, usb, 0, 0, 0, NO);
            blocks(YES, usb, 262144, 0, 0, NO);
            blocks(YES, usb, 262145, 0, 0, NO);
            blocks(YES, usb, 15 * 1024 * 1024, 0, 0, NO);
            blocks(YES, usb, 1024 * 1024 + 5, 3, 0, NO);
            blocks(YES, usb, 1024 * 1024 + 5, 0, 3, NO);
            blocks(YES, usb, 262145, 0, 0, YES);
        }
        capabilities = CKF_DIGEST;
        blocks(YES, YES, 17, 0, 0, NO);
        rejected(NO, CKF_DIGEST, CKR_OK, CKR_OK, NO);
        rejected(YES, CKF_HW, CKR_OK, CKR_OK, NO);
        rejected(YES, CKF_DIGEST, CKR_MECHANISM_PARAM_INVALID, CKR_OK, NO);
        rejected(YES, CKF_DIGEST, CKR_OK, CKR_DEVICE_REMOVED, NO);
        rejected(YES, CKF_DIGEST, CKR_OK, CKR_OK, YES);
        puts("Имитация rtpkcs11ecp. USB и NFC, OID, 15 МиБ, ошибки без повтора и входа, отмена.");
        puts("USB. Границы блоков, хвост, отмена при передаче и при завершении, обрыв до входа проверены.");
        puts("Потеря связи и ошибки PIN. Повторной авторизации и выдачи подписи нет.");
        return 0;
    }
}
