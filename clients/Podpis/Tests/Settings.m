#define TEST_SAVED_PIN 1
// Подмены работают на этапе компиляции. Даже если к Mac подключён
// настоящий токен, тест не открывает слот, не входит и не пишет на него.
#define DEBUG 1
#define C_FindObjectsInit SettingsFindInit
#define C_FindObjects SettingsFind
#define C_FindObjectsFinal SettingsFindFinal
#define C_GetAttributeValue SettingsReadRules
#define C_GetTokenInfo SettingsToken
#define C_EX_GetTokenInfoExtended SettingsExtended
#define C_GetSessionInfo SettingsSession
#define C_SetPIN SettingsChange
#define C_Login SettingsLogin
#define C_Logout SettingsLogout
#import "../App/Token.m"
#include <assert.h>

static CK_TOKEN_INFO_EXTENDED details;
static CK_STATE state;
static CK_RV result;
static unsigned calls, logins, logouts;
static CK_RV loginResult, logoutResult;
static UserPINRules policy;
static CK_ULONG policyState;
static BOOL querying;

CK_RV SettingsFindInit(CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR query, CK_ULONG n) {
    assert(!querying && session == 42 && n == 3);
    assert(query[0].type == CKA_CLASS && *(CK_OBJECT_CLASS *)query[0].pValue == CKO_HW_FEATURE);
    assert(query[1].type == CKA_HW_FEATURE_TYPE && *(CK_HW_FEATURE_TYPE *)query[1].pValue == CKH_VENDOR_PIN_POLICY);
    assert(query[2].type == CKA_VENDOR_USER_TYPE && *(CK_USER_TYPE *)query[2].pValue == CKU_USER);
    querying = YES;
    return CKR_OK;
}
CK_RV SettingsFind(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE_PTR objects, CK_ULONG n, CK_ULONG_PTR count) {
    assert(querying && n == 1 && s == 42);
    *objects = 12;
    *count = 1;
    return CKR_OK;
}
CK_RV SettingsFindFinal(CK_SESSION_HANDLE s) {
    assert(querying && s == 42);
    querying = NO;
    return CKR_OK;
}

// Флаги независимы. Отказ чтения политики не должен скрывать обычные
// сведения или превращаться в обещание, что подойдёт цифровой код.
CK_RV SettingsReadRules(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE object, CK_ATTRIBUTE_PTR attrs, CK_ULONG n) {
    assert(!querying && s == 42 && object == 12);
    if (!policy.known) return CKR_ATTRIBUTE_TYPE_INVALID;
    for (CK_ULONG i = 0; i < n; ++i) {
        void *p = attrs[i].pValue;
        switch (attrs[i].type) {
            case CKA_VENDOR_PIN_POLICY_STATE: *(CK_ULONG *)p = policyState; break;
            case CKA_VENDOR_PIN_POLICY_MIN_LENGTH: *(CK_BYTE *)p = policy.minimum; break;
            case CKA_VENDOR_PIN_POLICY_DIGIT_REQUIRED: *(CK_BBOOL *)p = policy.digit; break;
            case CKA_VENDOR_PIN_POLICY_UPPERCASE_REQUIRED: *(CK_BBOOL *)p = policy.upper; break;
            case CKA_VENDOR_PIN_POLICY_LOWERCASE_REQUIRED: *(CK_BBOOL *)p = policy.lower; break;
            case CKA_VENDOR_PIN_POLICY_SPEC_CHAR_REQUIRED: *(CK_BBOOL *)p = policy.special; break;
            case CKA_VENDOR_PIN_POLICY_DIFF_CHARS_REQUIRED: *(CK_BBOOL *)p = policy.different; break;
            default: abort();
        }
    }
    return CKR_OK;
}

CK_RV SettingsToken(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR token) {
    assert(slot == 9);
    *token = (CK_TOKEN_INFO){ .model = "ECP 3.0         ", .firmwareVersion = {3, 12} };
    return CKR_OK;
}

CK_RV SettingsExtended(CK_SLOT_ID slot, CK_TOKEN_INFO_EXTENDED_PTR info) {
    assert(slot == 9 && info->ulSizeofThisStructure == sizeof *info);
    *info = details;
    return CKR_OK;
}

CK_RV SettingsSession(CK_SESSION_HANDLE session, CK_SESSION_INFO_PTR info) {
    assert(session == 42);
    *info = (CK_SESSION_INFO){ .slotID = 9, .state = state };
    return CKR_OK;
}

CK_RV SettingsLogin(CK_SESSION_HANDLE s, CK_USER_TYPE user, CK_UTF8CHAR_PTR p, CK_ULONG n) {
    assert(s == 42 && user == CKU_USER && state == CKS_RW_PUBLIC_SESSION);
    assert(n == 7 && !memcmp(p, "old-mac", n));
    ++logins;
    assert(logins == 1 && !calls && !logouts);
    if (loginResult == CKR_PIN_INCORRECT) --details.ulUserRetryCountLeft;
    if (loginResult == CKR_OK) state = CKS_RW_USER_FUNCTIONS;
    return loginResult;
}

CK_RV SettingsLogout(CK_SESSION_HANDLE s) {
    ++logouts;
    assert(s == 42 && logins == 1 && calls == 1 && logouts == 1);
    assert(state == CKS_RW_USER_FUNCTIONS);
    state = CKS_RW_PUBLIC_SESSION;
    return logoutResult;
}

CK_RV SettingsChange(CK_SESSION_HANDLE session, CK_UTF8CHAR_PTR old, CK_ULONG n,
                     CK_UTF8CHAR_PTR next, CK_ULONG m) {
    ++calls;
    assert(session == 42 && calls == 1 && logins == 1 && !logouts);
    assert(state == CKS_RW_USER_FUNCTIONS);
    assert(n == 7 && !memcmp(old, "old-mac", n));
    assert(m == 8 && !memcmp(next, "new-test", m));
    if (result == CKR_PIN_INCORRECT) --details.ulUserRetryCountLeft;
    return result;
}

// Передаём только синтетические данные. Проверяем одновременно результат,
// количество команд и сообщение. Успех не должен требовать второго входа.
static void check(RutokenInfo *expected, CK_RV rv, unsigned writes, NSString *message) {
    calls = logins = logouts = 0;
    result = rv;
    NSError *error = nil;
    NSMutableData *a = [NSMutableData dataWithBytes:"old-mac" length:7];
    NSMutableData *b = [NSMutableData dataWithBytes:"new-test" length:8];
    PINTrace trace = {0};
    id ok = replaceUserPIN(9, 42, expected, a, b, &trace, &error);
    NSString *log = pinReport(trace, NO, YES, ok != nil);
    // Данные могут содержать любые символы. Отчёт не принимает ни сами
    // значения, ни их размеры, ни данные серийного номера и сертификатов.
    for (NSString *secret in @[@"old-mac", @"new-test", @"00010203040506FE", @"ECP 3.0"])
        assert(![log containsString:secret]);
    if (writes) {
        assert(trace.hasCode && trace.code == rv && !strcmp(trace.step, "C_SetPIN"));
        assert([log containsString:@"C_SetPIN"] && [log containsString:@"NFC"]);
        assert([log containsString:@"Вход пользователя выполнен"]);
        if (rv != CKR_OK) assert([error.localizedDescription containsString:pinCode(rv)]);
    } else {
        assert(![log containsString:@"C_SetPIN"]);
        assert([log containsString:@"не вызывалась"]);
    }
    assert(calls == writes && logouts == writes);
    if (loginResult != CKR_OK) {
        assert(logins == 1 && !writes && !strcmp(trace.step, "C_Login"));
        assert(trace.hasCode && trace.code == loginResult);
        assert([log containsString:@"C_Login"] && ![log containsString:@"Вход пользователя выполнен"]);
        assert([error.localizedDescription containsString:@"Команда смены PIN не отправлена"]);
    } else {
        // При локальном отказе, запрете смены или подмене устройства
        // преждевременный вход сам мог бы потратить попытку.
        assert(logins == writes);
    }
    if (message) assert(!ok && [error.localizedDescription containsString:message]);
    else assert(ok && !error);
    wipePIN(a);
    wipePIN(b);
    assert(!a.length && !b.length);
}

int main(void) {
    @autoreleasepool {
        state = CKS_RW_PUBLIC_SESSION;
        details = (CK_TOKEN_INFO_EXTENDED){
            .ulSizeofThisStructure = sizeof details, .flags = TOKEN_FLAGS_USER_CHANGE_USER_PIN,
            .ulMinUserPinLen = 6, .ulMaxUserPinLen = 32,
            .ulUserRetryCountLeft = 4, .ulMaxUserRetryCount = 10,
            .serialNumber = {0,1,2,3,4,5,6,0xFE}
        };
        details.ulMaxUserPinLen = 249;
        RutokenInfo *unknown = inspectToken(9, 42, NULL, NULL);
        assert([unknown.pinGuidance containsString:@"Не удалось"] && unknown.remaining == 4);
        // Имитация второго касания. До чтения ключей и входа надо отвергнуть
        // другой носитель, отсутствие привязки и последний шанс ввода PIN.
        SigningOperation *job = [[SigningOperation alloc] initWithBuffer:[NSMutableData dataWithLength:6] usb:NO];
        job.usingSavedPIN = YES;
        for (NSString *serial in @[@"другой", @"", unknown.serial]) {
            job.expectedTokenSerial = serial.length ? serial : nil;
            if ([serial isEqual:unknown.serial]) details.ulUserRetryCountLeft = 1;
            NSError *issue = nil;
            assert(!process(9, 42, @[], [Certificate new], job, &issue));
            assert(issue && !logins && !job.verifiedPIN && !job.pinRejected);
        }
        [job erase];
        details.ulUserRetryCountLeft = 4;
        policy = (UserPINRules){ .known = YES, .minimum = 8, .digit = YES, .upper = YES,
            .lower = YES, .special = YES, .different = YES };
        RutokenInfo *complex = inspectToken(9, 42, NULL, NULL);
        assert(complex.minimumBytes == 8 && complex.maximumBytes == 249);
        for (NSString *word in @[@"цифру", @"заглавную", @"строчную", @"спецсимвол", @"разных"])
            assert([complex.pinGuidance containsString:word]);
        assert(![complex.pinGuidance containsString:@"одни цифры"]);
        policy = (UserPINRules){ .known = YES };
        policyState = PIN_POLICY_STATE_HAS_UNKNOWN_NONDEFAULT_ATTRIBUTES;
        assert([inspectToken(9, 42, NULL, NULL).pinGuidance containsString:@"Не удалось"]);
        policyState = PIN_POLICY_STATE_WELL_DEFINED;
        RutokenInfo *token = inspectToken(9, 42, NULL, NULL);
        assert([token.pinGuidance containsString:@"одни цифры"]);
        assert([token.pinGuidance containsString:@"буквы"] && ![token.pinGuidance containsString:@"байт"]);
        assert(token.minimumBytes == 6 && token.maximumBytes == 249 && !querying);
        puts("Подсказки PIN. Проверены цифры, обязательные символы, длина и недоступные правила без входа.");
        assert([token.model isEqual:@"ECP 3.0"] && [token.firmware isEqual:@"3.12"]);
        assert([token.serial isEqual:@"00010203040506FE"] && token.userMayChange);
        assert(token.remaining == 4 && token.maximum == 10 && !calls);
        PINTrace trace = {0};
        assert(inspectToken(9, 42, &trace, NULL));
        assert(!calls && !logins && !logouts && trace.user && !trace.admin && trace.hasPolicy);
        NSString *read = pinReport(trace, YES, NO, YES);
        assert([read containsString:@"только пользователь"] && [read containsString:@"USB"]);
        assert([read containsString:@"C_EX_GetTokenInfoExtended"] && ![read containsString:@"C_SetPIN"]);
        assert([pinCode(CKR_DEVICE_ERROR) isEqual:@"CKR_DEVICE_ERROR (0x00000030)"]);
        assert([pinCode(0x80001234UL) isEqual:@"0x80001234"]);
        // Моделируем устройство, которое требует C_Login до C_SetPIN.
        // Отказ входа должен исключать запись даже при неоднозначной
        // ошибке связи. Попытки перечитываются без повторного входа.
        loginResult = CKR_PIN_INCORRECT;
        check(token, CKR_OK, 0, @"3 из 10");
        assert(details.ulUserRetryCountLeft == 3);
        details.ulUserRetryCountLeft = 4;
        loginResult = CKR_DEVICE_REMOVED;
        check(token, CKR_OK, 0, @"C_Login · CKR_DEVICE_REMOVED");
        loginResult = CKR_PIN_LOCKED;
        check(token, CKR_OK, 0, @"заблокирован");
        loginResult = CKR_USER_ALREADY_LOGGED_IN;
        check(token, CKR_OK, 0, @"C_Login · CKR_USER_ALREADY_LOGGED_IN");
        loginResult = CKR_OK;
        logoutResult = CKR_DEVICE_REMOVED;
        check(token, CKR_OK, 1, nil);
        logoutResult = CKR_OK;
        check(token, CKR_DEVICE_ERROR, 1, @"только пользователь");
        details.flags |= TOKEN_FLAGS_ADMIN_CHANGE_USER_PIN;
        check(token, CKR_DEVICE_ERROR, 1, @"C_SetPIN · CKR_DEVICE_ERROR (0x00000030)");
        check(token, CKR_FUNCTION_REJECTED, 1, @"отклонил команду");
        check(token, CKR_USER_NOT_LOGGED_IN, 1, @"C_SetPIN · CKR_USER_NOT_LOGGED_IN (0x00000101)");
        check(token, CKR_PIN_TOO_WEAK, 1, @"правила сложности");
        check(token, 0x80001234UL, 1, @"C_SetPIN · 0x80001234");
        check(token, CKR_OK, 1, nil);
        check(token, CKR_DEVICE_REMOVED, 1, @"мог измениться");
        check(token, CKR_PIN_IN_HISTORY, 1, @"использовался");
        check(token, CKR_INAPPROPRIATE_PIN, 1, @"правила сложности");
        check(token, CKR_PIN_LOCKED, 1, @"заблокирован");
        check(token, CKR_PIN_INCORRECT, 1, @"3 из 10");
        check(token, CKR_OK, 0, @"уменьшилось");
        details.ulUserRetryCountLeft = 0;
        check(token, CKR_OK, 0, @"заблокирован");
        details.ulUserRetryCountLeft = 4;
        details.serialNumber[7] = 0xFF;
        check(token, CKR_OK, 0, @"тот же Рутокен");
        details.serialNumber[7] = 0xFE;
        details.flags = TOKEN_FLAGS_ADMIN_CHANGE_USER_PIN;
        check(token, CKR_OK, 0, @"не разрешает");
        details.flags = TOKEN_FLAGS_USER_CHANGE_USER_PIN;
        details.ulMinUserPinLen = 9;
        check(token, CKR_OK, 0, @"Длина");
        details.ulMinUserPinLen = 6;
        state = CKS_RW_SO_FUNCTIONS;
        check(token, CKR_OK, 0, @"Сеанс");
        state = CKS_RO_PUBLIC_SESSION;
        check(token, CKR_OK, 0, @"Сеанс");
        details.ulSizeofThisStructure = 0;
        check(token, CKR_OK, 0, @"прочитать");
        puts("Смена PIN. Вход CKU_USER, одна запись и выход в том же сеансе. При отказе входа команды смены нет.");
        puts("Мой Рутокен. Сведения и попытки, смена PIN, запрет записи, подмена токена, отказ и обрыв без повтора проверены.");
    }
    return 0;
}
