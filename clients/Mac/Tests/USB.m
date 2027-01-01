// Через публичные точки входа macOS проверяем полный путь от выбора
// слота до очистки PIN. Все команды, которые могут прочитать токен,
// войти на него или сменить PIN, заменены на этапе компиляции.
#define PODPIS_MAC 1
#define C_Initialize TestInitialize
#define C_GetSlotList TestSlots
#define C_OpenSession TestOpen
#define C_CloseSession TestClose
#define C_FindObjectsInit TestFindInit
#define C_FindObjects TestFind
#define C_FindObjectsFinal TestFindFinal
#define C_GetAttributeValue TestAttribute
#define C_GetTokenInfo TestInfo
#define C_EX_GetTokenInfoExtended TestMore
#define C_GetSessionInfo TestSession
#define C_GetMechanismInfo TestMechanism
#define C_DigestInit TestDigestInit
#define C_Digest TestDigest
#define C_DigestUpdate TestDigestUpdate
#define C_DigestFinal TestDigestFinal
#define C_GetFunctionList TestFunctions
#define C_Login TestLogin
#define C_SetPIN TestWrite
#define C_Logout TestLogout
#import "../../Podpis/App/Token.m"
#include <assert.h>

static unsigned opened, closed, logins, writes, logouts;
static CK_ULONG currentInterface = INTERFACE_TYPE_USB;
static CK_RV loginReply, writeReply;
static CK_BYTE serial = 1;
static BOOL writing, found;
static CK_RV infoReply;
static CK_OBJECT_HANDLE objectID;
static unsigned inspected, digests;
static NSData *testDER;

CK_RV TestInitialize(CK_VOID_PTR args) { return CKR_OK; }
CK_RV TestSlots(CK_BBOOL active, CK_SLOT_ID_PTR slots, CK_ULONG_PTR count) {
    assert(active);
    if (slots) { assert(*count == 1); *slots = 7; }
    *count = 1;
    return CKR_OK;
}
CK_RV TestOpen(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR app, CK_NOTIFY notify, CK_SESSION_HANDLE_PTR s) {
    assert(slot == 7 && (flags & CKF_SERIAL_SESSION) && (opened == closed));
    ++opened;
    *s = 41;
    writing = !!(flags & CKF_RW_SESSION);
    return CKR_OK;
}
CK_RV TestClose(CK_SESSION_HANDLE s) {
    assert(s == 41 && opened == closed + 1);
    ++closed;
    return CKR_OK;
}
CK_RV TestFindInit(CK_SESSION_HANDLE s, CK_ATTRIBUTE_PTR attrs, CK_ULONG n) {
    assert(s == 41 && attrs[0].type == CKA_CLASS);
    // В варианте с недоступной политикой форма всё равно открывается.
    // Данные о транспорте всегда возвращаются через CKO_HW_FEATURE.
    if (n == 3) return CKR_ATTRIBUTE_TYPE_INVALID;
    CK_OBJECT_CLASS kind = *(CK_OBJECT_CLASS *)attrs[0].pValue;
    if (kind == CKO_HW_FEATURE) {
        assert(n == 2 && attrs[1].type == CKA_HW_FEATURE_TYPE);
        objectID = 5;
    } else if (kind == CKO_CERTIFICATE) {
        assert(n == 1 && testDER);
        objectID = 6;
    } else {
        assert(n == 2 && attrs[1].type == CKA_ID && attrs[1].ulValueLen == 1);
        assert(kind == CKO_PUBLIC_KEY || kind == CKO_PRIVATE_KEY);
        // После удачного входа имитируем отсутствие закрытого ключа.
        // Это отделяет подтверждение PIN от результата подписания.
        objectID = kind == CKO_PUBLIC_KEY ? 7 : CK_INVALID_HANDLE;
    }
    found = NO;
    return CKR_OK;
}
CK_RV TestFind(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE_PTR objects, CK_ULONG capacity, CK_ULONG_PTR count) {
    assert(s == 41 && capacity > 0);
    *count = found || objectID == CK_INVALID_HANDLE ? 0 : 1;
    *objects = objectID;
    found = YES;
    return CKR_OK;
}
CK_RV TestFindFinal(CK_SESSION_HANDLE s) { return CKR_OK; }
CK_RV TestAttribute(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE id, CK_ATTRIBUTE_PTR a, CK_ULONG count) {
    assert(s == 41 && count == 1);
    NSData *value;
    if (id == 5) {
        assert(a->type == CKA_VENDOR_CURRENT_TOKEN_INTERFACE);
        value = [NSData dataWithBytes:&currentInterface length:sizeof currentInterface];
    } else {
        assert(id == 6 && (a->type == CKA_VALUE || a->type == CKA_ID));
        value = a->type == CKA_VALUE ? testDER : [NSData dataWithBytes:"k" length:1];
    }
    if (a->pValue) {
        assert(a->ulValueLen >= value.length);
        memcpy(a->pValue, value.bytes, value.length);
    }
    a->ulValueLen = value.length;
    return CKR_OK;
}
CK_RV TestInfo(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR info) {
    *info = (CK_TOKEN_INFO){.model = "ECP 3.0"};
    return CKR_OK;
}
CK_RV TestMore(CK_SLOT_ID slot, CK_TOKEN_INFO_EXTENDED_PTR info) {
    assert(slot == 7 && opened == closed + 1);
    ++inspected;
    if (infoReply != CKR_OK) return infoReply;
    *info = (CK_TOKEN_INFO_EXTENDED){
        .ulSizeofThisStructure = sizeof *info, .flags = TOKEN_FLAGS_USER_CHANGE_USER_PIN,
        .ulMinUserPinLen = 6, .ulMaxUserPinLen = 249,
        .ulMaxUserRetryCount = 10, .ulUserRetryCountLeft = 4, .serialNumber = {serial}
    };
    return CKR_OK;
}
CK_RV TestSession(CK_SESSION_HANDLE s, CK_SESSION_INFO_PTR info) {
    assert(s == 41 && writing);
    *info = (CK_SESSION_INFO){.slotID = 7, .state = CKS_RW_PUBLIC_SESSION};
    return CKR_OK;
}
// Проверяем порядок команд и их число. Настоящий алгоритм и формат
// подписи проверяет Gost.m. Здесь имитируем только короткие входные данные.
CK_RV TestMechanism(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info) {
    assert(slot == 7 && type == CKM_GOSTR3411_12_256);
    info->flags = CKF_DIGEST;
    return CKR_OK;
}
CK_RV TestDigestInit(CK_SESSION_HANDLE s, CK_MECHANISM_PTR mechanism) {
    assert(s == 41 && writing && mechanism->pParameter && !logins);
    return CKR_OK;
}
CK_RV TestDigest(CK_SESSION_HANDLE s, CK_BYTE_PTR bytes, CK_ULONG length,
                 CK_BYTE_PTR digest, CK_ULONG_PTR size) {
    assert(s == 41 && length == 1 && *size == 32 && !logins);
    ++digests;
    memset(digest, *bytes, *size);
    return CKR_OK;
}
CK_RV TestDigestUpdate(CK_SESSION_HANDLE s, CK_BYTE_PTR data, CK_ULONG length) { return CKR_FUNCTION_FAILED; }
CK_RV TestDigestFinal(CK_SESSION_HANDLE s, CK_BYTE_PTR data, CK_ULONG_PTR size) { return CKR_FUNCTION_FAILED; }
CK_RV TestFunctions(CK_FUNCTION_LIST_PTR_PTR api) { return CKR_FUNCTION_FAILED; }
CK_RV TestLogin(CK_SESSION_HANDLE s, CK_USER_TYPE user, CK_UTF8CHAR_PTR pin, CK_ULONG n) {
    assert(writing && s == 41 && user == CKU_USER && n == 7 && !memcmp(pin, "example", n));
    ++logins;
    return loginReply;
}
CK_RV TestWrite(CK_SESSION_HANDLE s, CK_UTF8CHAR_PTR before, CK_ULONG n, CK_UTF8CHAR_PTR after, CK_ULONG m) {
    assert(writing && s == 41 && n == 7 && m == 8 && !memcmp(after, "Ёжик", m));
    ++writes;
    return writeReply;
}
CK_RV TestLogout(CK_SESSION_HANDLE s) { ++logouts; return CKR_OK; }

static void attempt(RutokenInfo *info, BOOL success, int expectedLogins, int expectedWrites) {
    NSError *error = nil;
    NSMutableData *a = [NSMutableData dataWithBytes:"example" length:7];
    NSMutableData *b = [NSMutableData dataWithBytes:"Ёжик" length:8];
    logins = writes = logouts = 0;
    BOOL ok = [Token changeUserPIN:a replacement:b expected:info usb:YES error:&error];
    assert(ok == success && (success == (error == nil)));
    assert(a.length == 0 && b.length == 0 && opened == closed);
    assert(logins == expectedLogins && writes == expectedWrites && logouts == writes);
}

// Открытый сертификат одинаков на обоих имитируемых носителях. Одной
// проверки DER для сохранённого PIN недостаточно. Одноразовый программный
// ключ нужен только для тестового X.509 и сразу после этого освобождается.
static NSData *makeCertificate(void) {
    assert(StartCrypto());
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(NID_id_GostR3410_2012_256, rt_eng_get0_engine());
    EVP_PKEY *key = NULL;
    assert(ctx && EVP_PKEY_keygen_init(ctx) > 0 &&
           EVP_PKEY_CTX_ctrl_str(ctx, "paramset", "A") > 0 && EVP_PKEY_keygen(ctx, &key) > 0);
    EVP_PKEY_CTX_free(ctx);
    X509 *cert = X509_new();
    assert(cert && X509_set_version(cert, 2) && ASN1_INTEGER_set(X509_get_serialNumber(cert), 42));
    X509_gmtime_adj(X509_getm_notBefore(cert), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
    X509_NAME *name = X509_get_subject_name(cert);
    assert(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"USB test", -1, -1, 0));
    assert(X509_set_issuer_name(cert, name) && X509_set_pubkey(cert, key));
    assert(X509_sign(cert, key, EVP_get_digestbynid(NID_id_GostR3411_2012_256)) > 0);
    EVP_PKEY_free(key);
    unsigned char *der = NULL;
    int n = i2d_X509(cert, &der);
    assert(n > 0);
    NSData *bytes = [NSData dataWithBytes:der length:(NSUInteger)n];
    OPENSSL_free(der);
    X509_free(cert);
    return bytes;
}

static Certificate *readCertificate(void) {
    unsigned before = opened;
    inspected = logins = 0;
    NSArray<Certificate *> *certs = [Token readCertificatesViaUSB:YES error:NULL];
    assert(certs.count == 1 && !writing && !logins && inspected == 1);
    assert(opened == before + 1 && opened == closed);
    return certs.firstObject;
}

static void signAttempt(Certificate *cert, NSString *expected, CK_RV reply, BOOL reachesLogin, BOOL rejected) {
    unsigned before = opened;
    inspected = digests = logins = writes = logouts = 0;
    loginReply = reply;
    NSMutableData *buffer = [NSMutableData dataWithBytes:"example" length:7];
    SigningOperation *op = [[SigningOperation alloc] initWithBuffer:buffer usb:YES fastMode:YES];
    op.expectedTokenSerial = expected;
    NSError *error = nil;
    NSArray *files = @[[NSData dataWithBytes:"a" length:1], [NSData dataWithBytes:"b" length:1]];
    BOOL signedFiles = [Token sign:files certificate:cert operation:op error:&error];
    // В этом тесте закрытого ключа нет даже при успешном C_Login.
    assert(!signedFiles && error && !op.detachedSignatures.count);
    assert(inspected == (expected ? 1 : 0));
    assert(digests == (reachesLogin ? 2 : 0) && logins == (reachesLogin ? 1 : 0));
    assert(op.loginSucceeded == (reachesLogin && reply == CKR_OK));
    assert(op.pinRejected == rejected && logouts == (op.loginSucceeded ? 1 : 0));
    assert(!buffer.length && !writes && opened == before + 1 && opened == closed);
}

static void checkBoundPIN(void) {
    currentInterface = INTERFACE_TYPE_USB;
    testDER = makeCertificate();
    Certificate *first = readCertificate();
    assert([first.tokenSerial isEqualToString:@"0100000000000000"]);
    assert(![first.serial isEqualToString:first.tokenSerial]);
    assert(![[Certificate alloc] initWithDER:testDER].tokenSerial);
    signAttempt(first, first.tokenSerial, CKR_OK, YES, NO);
    signAttempt(first, first.tokenSerial, CKR_PIN_INCORRECT, YES, YES);
    signAttempt(first, first.tokenSerial, CKR_PIN_LOCKED, YES, YES);
    signAttempt(first, first.tokenSerial, CKR_PIN_INVALID, YES, YES);
    signAttempt(first, first.tokenSerial, CKR_PIN_LEN_RANGE, YES, YES);
    signAttempt(first, first.tokenSerial, CKR_DEVICE_REMOVED, YES, NO);
    serial = 2;
    Certificate *other = readCertificate();
    assert([other.der isEqualToData:first.der] && ![other.tokenSerial isEqualToString:first.tokenSerial]);
    signAttempt(first, first.tokenSerial, CKR_OK, NO, NO);
    // Устройство не сообщает номер. Ручной ввод доступен, автоматическая
    // передача ранее сохранённого PIN исключена даже при том же сертификате.
    serial = 0;
    Certificate *unknown = readCertificate();
    assert(!unknown.tokenSerial);
    signAttempt(first, first.tokenSerial, CKR_OK, NO, NO);
    signAttempt(unknown, nil, CKR_OK, YES, NO);
    serial = 1;
    infoReply = CKR_FUNCTION_NOT_SUPPORTED;
    assert(!readCertificate().tokenSerial);
    signAttempt(first, first.tokenSerial, CKR_OK, NO, NO);
    signAttempt(first, nil, CKR_OK, YES, NO);
    puts("Привязка PIN к USB. Номер в том же сеансе, подмена при одинаковом DER, ручной ввод без номера, один вход на пакет и различение отказа PIN и обрыва.");
}

int main(void) {
    @autoreleasepool {
        RutokenInfo *info = [Token infoViaUSB:YES error:NULL];
        assert(info && info.userMayChange && info.remaining == 4 && !writing && !logins && opened == closed);
        attempt(info, YES, 1, 1);
        writeReply = CKR_DEVICE_REMOVED;
        attempt(info, NO, 1, 1);
        loginReply = CKR_PIN_INCORRECT;
        attempt(info, NO, 1, 0);
        serial = 2;
        attempt(info, NO, 0, 0);
        serial = 1;
        currentInterface = INTERFACE_TYPE_NFC_TYPE_A;
        attempt(info, NO, 0, 0);
        assert(opened == 6 && closed == 6);
        puts("Мост macOS → USB. Чтение, смена PIN, потеря связи, отказ входа, подмена токена и другой интерфейс. Все сеансы закрыты, буферы очищены.");
        checkBoundPIN();
    }
    return 0;
}
