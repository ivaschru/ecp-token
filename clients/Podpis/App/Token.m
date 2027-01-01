#import "Token.h"
#define OPENSSL_SUPPRESS_DEPRECATED
#include <rtpkcs11ecp/rtpkcs11.h>
#include <rtengine/engine.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>
#import "Envelope.h"
#if TARGET_OS_IOS
#import "NFCSession.h"
#endif

@interface Certificate ()
@property (nonatomic, readwrite, copy) NSString *tokenSerial;
#if TARGET_OS_IOS || defined(TEST_SAVED_PIN)
@property (nonatomic, readwrite) NSUInteger remainingPINAttempts;
#endif
@end

@implementation Certificate
static NSString *field(X509_NAME *name, int nid) {
    int index = X509_NAME_get_index_by_NID(name, nid, -1);
    if (index < 0) return @"";
    unsigned char *utf8 = NULL;
    int count = ASN1_STRING_to_UTF8(&utf8, X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, index)));
    NSString *value = count > 0 ? [[NSString alloc] initWithBytes:utf8 length:count
                                                       encoding:NSUTF8StringEncoding] : nil;
    OPENSSL_free(utf8);
    return value ?: @"";
}

static NSString *nameField(X509_NAME *name) {
    NSString *cn = field(name, NID_commonName);
    if (cn.length) return cn;
    NSString *org = field(name, NID_organizationName);
    return org.length ? org : NSLocalizedString(@"Без названия", nil);
}

- (instancetype)initWithDER:(NSData *)der {
    if (!(self = [super init])) return nil;
    const unsigned char *bytes = der.bytes;
    X509 *cert = d2i_X509(NULL, &bytes, (long)der.length);
    if (!cert) return nil;
    @try {
        // Прототип поддерживает ровно тот вариант ГОСТ, который проверен
        // при чтении токена. Период действия не доказывает доверие к УЦ.
        EVP_PKEY *pub = X509_get0_pubkey(cert);
        if (!pub || EVP_PKEY_id(pub) != NID_id_GostR3410_2012_256 ||
            !(X509_get_key_usage(cert) & (KU_DIGITAL_SIGNATURE | KU_NON_REPUDIATION))) return nil;
        _der = [der copy];
        X509_NAME *subject = X509_get_subject_name(cert);
        _owner = nameField(subject);
        _person = [[NSString stringWithFormat:@"%@ %@", field(subject, NID_surname),
                      field(subject, NID_givenName)] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        _issuer = nameField(X509_get_issuer_name(cert));
        _current = X509_cmp_current_time(X509_get0_notBefore(cert)) < 0 &&
                   X509_cmp_current_time(X509_get0_notAfter(cert)) > 0;
        struct tm begin = {0}, end = {0};
        if (!ASN1_TIME_to_tm(X509_get0_notBefore(cert), &begin)) return nil;
        _validFrom = [NSString stringWithFormat:@"%02d.%02d.%d", begin.tm_mday, begin.tm_mon+1, begin.tm_year+1900];
        if (!ASN1_TIME_to_tm(X509_get0_notAfter(cert), &end)) return nil;
        _expires = [NSString stringWithFormat:@"%02d.%02d.%d", end.tm_mday, end.tm_mon+1, end.tm_year+1900];
        // OpenSSL уже привёл время к UTC. Локальный mktime сдвинул бы
        // границу на величину часового пояса, иногда на соседнюю дату.
        _expiresAt = [NSDate dateWithTimeIntervalSince1970:timegm(&end)];
        BIGNUM *serial = ASN1_INTEGER_to_BN(X509_get_serialNumber(cert), NULL);
        char *hex = serial ? BN_bn2hex(serial) : NULL;
        _serial = hex ? [NSString stringWithUTF8String:hex] : @"—";
        OPENSSL_free(hex);
        BN_free(serial);
        return self;
    } @finally { X509_free(cert); }
}
@end

static id problem(NSError **error, NSString *message) {
    if (error) *error = [NSError errorWithDomain:@"Podpis" code:1
                                      userInfo:@{NSLocalizedDescriptionKey:message}];
    return nil;
}

static id lost(NSError **error) {
    return problem(error, NSLocalizedString(@"Связь с Рутокеном потеряна. Проверьте подключение и повторите операцию.", nil));
}

// Swift вызывает мост из одной последовательной очереди. Движок регистрируется
// до разбора X.509, чтобы OpenSSL распознал российские алгоритмы. Для случайных
// чисел оставляем стандартный генератор библиотеки.
BOOL StartCrypto(void) {
    static BOOL initialized;
    if (initialized) return YES;

    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG | OPENSSL_INIT_NO_ATEXIT, NULL)
        || !rt_eng_load_engine()) return NO;
    ENGINE *engine = rt_eng_get0_engine();
    initialized = engine && ENGINE_init(engine) &&
                  ENGINE_set_default(engine, ENGINE_METHOD_ALL & ~ENGINE_METHOD_RAND);
    return initialized;
}

// Проверка чужой подписи не должна обращаться к считывателям или запускать
// NFC. Инициализация PKCS#11 нужна только при обращении к самому токену.
#if !TARGET_OS_SIMULATOR
static BOOL initializeLibraries(void) {
    static BOOL ready;
    if (ready) return YES;
    CK_C_INITIALIZE_ARGS args = { .flags = CKF_OS_LOCKING_OK };
    CK_RV rv = C_Initialize(&args);
    ready = (rv == CKR_OK || rv == CKR_CRYPTOKI_ALREADY_INITIALIZED) && StartCrypto();
    return ready;
}
#endif

// NULL означает сбой обмена, пустой массив – успешный поиск без совпадений.
// Завершаем поиск до чтения атрибутов или запуска второй операции в сессии.
static NSArray<NSNumber *> *objects(CK_SESSION_HANDLE session, CK_OBJECT_CLASS kind,
                                     CK_ATTRIBUTE_TYPE filter, NSData *value) {
    CK_ATTRIBUTE query[] = {{CKA_CLASS, &kind, sizeof kind},
                            {filter, (void *)value.bytes, value.length}};
    if (C_FindObjectsInit(session, query, value ? 2 : 1) != CKR_OK) return nil;
    NSMutableArray *found = [NSMutableArray array];
    CK_RV rv;
    CK_ULONG count;
    do {
        CK_OBJECT_HANDLE batch[8];
        rv = C_FindObjects(session, batch, 8, &count);
        if (rv != CKR_OK) break;
        for (CK_ULONG i = 0; i < count; ++i) [found addObject:@(batch[i])];
    } while (count);
    CK_RV end = C_FindObjectsFinal(session);
    return rv == CKR_OK && end == CKR_OK ? found : nil;
}

static NSData *attribute(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object, CK_ATTRIBUTE_TYPE type) {
    CK_ATTRIBUTE a = {type, NULL, 0};
    if (C_GetAttributeValue(session, object, &a, 1) != CKR_OK ||
        a.ulValueLen == CK_UNAVAILABLE_INFORMATION) return nil;
    NSMutableData *data = [NSMutableData dataWithLength:a.ulValueLen];
    a.pValue = data.mutableBytes;
    if (C_GetAttributeValue(session, object, &a, 1) != CKR_OK) return nil;
    data.length = a.ulValueLen;
    return data;
}

// CKA_VENDOR_CURRENT_TOKEN_INTERFACE описывает фактическое подключение,
// тогда как перечень поддерживаемых интерфейсов одинаков для обоих режимов.
#if !TARGET_OS_SIMULATOR
static BOOL matchesTransport(CK_ULONG mask, BOOL usb) {
    CK_ULONG nfc = INTERFACE_TYPE_NFC_TYPE_A | INTERFACE_TYPE_NFC_TYPE_B;
    return usb ? (mask & INTERFACE_TYPE_USB) && !(mask & nfc)
               : (mask & nfc) && !(mask & INTERFACE_TYPE_USB);
}

static BOOL matchesSession(CK_SESSION_HANDLE session, BOOL usb) {
    CK_ULONG feature = CKH_VENDOR_TOKEN_INFO;
    NSData *filter = [NSData dataWithBytes:&feature length:sizeof feature];
    NSNumber *object = objects(session, CKO_HW_FEATURE, CKA_HW_FEATURE_TYPE, filter).firstObject;
    if (!object) return NO;
    NSData *data = attribute(session, object.unsignedLongValue, CKA_VENDOR_CURRENT_TOKEN_INTERFACE);
    CK_ULONG mask = 0;
    if (data.length > sizeof mask || !data.length) return NO;
    [data getBytes:&mask length:data.length];
    return matchesTransport(mask, usb);
}
#endif

// Условия смены PIN доступны без входа через объект CKH_VENDOR_PIN_POLICY.
// Запрашиваем именно CKU_USER, чтобы не показать правила администратора.
// https://dev.rutoken.ru/pages/viewpage.action?pageId=79462816
typedef struct {
    CK_BYTE minimum;
    CK_BBOOL digit, upper, lower, special, different;
    BOOL known;
} UserPINRules;

static UserPINRules readUserPINRules(CK_SESSION_HANDLE session) {
    CK_OBJECT_CLASS kind = CKO_HW_FEATURE;
    CK_HW_FEATURE_TYPE type = CKH_VENDOR_PIN_POLICY;
    CK_USER_TYPE user = CKU_USER;
    CK_ATTRIBUTE query[] = {
        { CKA_CLASS, &kind, sizeof kind },
        { CKA_HW_FEATURE_TYPE, &type, sizeof type },
        { CKA_VENDOR_USER_TYPE, &user, sizeof user }
    };
    if (C_FindObjectsInit(session, query, 3) != CKR_OK) return (UserPINRules){0};
    CK_OBJECT_HANDLE object;
    CK_ULONG count = 0;
    CK_RV found = C_FindObjects(session, &object, 1, &count);
    CK_RV closed = C_FindObjectsFinal(session);
    if (found != CKR_OK || closed != CKR_OK || !count) return (UserPINRules){0};

    // Один запрос, без дополнительных касаний. Если драйвер не знает
    // всех активных ограничений, нельзя обещать, что одних цифр достаточно.
    // Сведения об устройстве и смена PIN при этом по-прежнему доступны.
    UserPINRules rules = {0};
    CK_ULONG state = 0;
    CK_ATTRIBUTE attrs[] = {
        { CKA_VENDOR_PIN_POLICY_STATE, &state, sizeof state },
        { CKA_VENDOR_PIN_POLICY_MIN_LENGTH, &rules.minimum, sizeof rules.minimum },
        { CKA_VENDOR_PIN_POLICY_DIGIT_REQUIRED, &rules.digit, sizeof rules.digit },
        { CKA_VENDOR_PIN_POLICY_UPPERCASE_REQUIRED, &rules.upper, sizeof rules.upper },
        { CKA_VENDOR_PIN_POLICY_LOWERCASE_REQUIRED, &rules.lower, sizeof rules.lower },
        { CKA_VENDOR_PIN_POLICY_SPEC_CHAR_REQUIRED, &rules.special, sizeof rules.special },
        { CKA_VENDOR_PIN_POLICY_DIFF_CHARS_REQUIRED, &rules.different, sizeof rules.different }
    };
    const CK_ULONG n = sizeof attrs / sizeof attrs[0];
    if (C_GetAttributeValue(session, object, attrs, n) != CKR_OK ||
        (state != PIN_POLICY_STATE_WELL_DEFINED && state != PIN_POLICY_STATE_HAS_UNKNOWN_ATTRIBUTES))
        return (UserPINRules){0};
    for (CK_ULONG i = 0; i < n; ++i) {
        if (attrs[i].ulValueLen != (i == 0 ? sizeof state : sizeof(CK_BYTE)))
            return (UserPINRules){0};
    }
    rules.known = YES;
    return rules;
}

static NSString *describePIN(UserPINRules rules) {
    if (!rules.known)
        return NSLocalizedString(@"Можно вводить цифры, латинские буквы и знаки (!, @, #). Не удалось узнать, достаточно ли одних цифр.", nil);
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    if (rules.digit) [parts addObject:NSLocalizedString(@"цифру", nil)];
    if (rules.upper) [parts addObject:NSLocalizedString(@"заглавную букву", nil)];
    if (rules.lower) [parts addObject:NSLocalizedString(@"строчную букву", nil)];
    if (rules.special) [parts addObject:NSLocalizedString(@"спецсимвол", nil)];
    NSString *hint;
    if (!rules.upper && !rules.lower && !rules.special) {
        hint = rules.digit
            ? NSLocalizedString(@"Можно ввести одни цифры или добавить латинские буквы и знаки (!, @, #). Нужна хотя бы одна цифра.", nil)
            : NSLocalizedString(@"Можно ввести одни цифры. Латинские буквы и знаки (!, @, #) тоже подходят.", nil);
    } else {
        NSListFormatter *list = [NSListFormatter new];
        // Союз между требованиями PIN должен совпадать с языком приложения.
        // В утилитах без каталога строк используется исходный русский текст.
        NSString *language = NSBundle.mainBundle.preferredLocalizations.firstObject;
        list.locale = [NSLocale localeWithLocaleIdentifier:
                       [@[@"uk", @"en-GB"] containsObject:language] ? language : @"ru_RU"];
        hint = [NSString stringWithFormat:NSLocalizedString(@"Можно вводить цифры, латинские буквы и знаки (!, @, #). Добавьте %@.", nil),
                [list stringFromItems:parts]];
    }
    return rules.different ? [hint stringByAppendingString:NSLocalizedString(@" Используйте хотя бы два разных символа.", nil)] : hint;
}

// CK_TOKEN_INFO.model занимает фиксированное поле, заполненное пробелами.
// Серийный номер получаем из восьми байт Big Endian, как в SDK Рутокена.
// Отображение и сравнение используют все разряды, включая ведущие нули.
@implementation RutokenInfo
- (instancetype)initWithToken:(const CK_TOKEN_INFO *)token details:(const CK_TOKEN_INFO_EXTENDED *)details
                         rules:(UserPINRules)rules {
    if (!(self = [super init])) return nil;
    NSString *value = [[NSString alloc] initWithBytes:token->model
                                              length:strnlen((const char *)token->model, sizeof token->model)
                                            encoding:NSUTF8StringEncoding];
    _model = [value stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    if (!_model.length) _model = NSLocalizedString(@"Рутокен", nil);
    _firmware = [NSString stringWithFormat:@"%u.%u", token->firmwareVersion.major, token->firmwareVersion.minor];
    NSMutableString *hex = [NSMutableString string];
    for (size_t i = 0; i < sizeof details->serialNumber; ++i)
        [hex appendFormat:@"%02X", details->serialNumber[i]];
    _serial = hex.copy;
    _maximum = details->ulMaxUserRetryCount;
    _remaining = (token->flags & CKF_USER_PIN_LOCKED) ? 0 : details->ulUserRetryCountLeft;
    _minimumBytes = MAX(details->ulMinUserPinLen, rules.minimum);
    _pinGuidance = describePIN(rules);
    _maximumBytes = details->ulMaxUserPinLen;
    _userMayChange = (details->flags & TOKEN_FLAGS_USER_CHANGE_USER_PIN) != 0 &&
                     !(token->flags & CKF_WRITE_PROTECTED);
    return self;
}

#if DEBUG && TARGET_OS_SIMULATOR
// Данные для просмотра формы без считывателя. Команду записи симулятор
// не эмулирует и никогда не показывает фиктивное успешное изменение.
+ (instancetype)fixture {
    CK_TOKEN_INFO token = { .model = "Rutoken ECP 3.0", .firmwareVersion = {3, 0} };
    CK_TOKEN_INFO_EXTENDED details = { .serialNumber = {0,0,0,0,0,0,0,1},
        .ulUserRetryCountLeft = 3, .ulMaxUserRetryCount = 10, .ulMinUserPinLen = 6,
        .ulMaxUserPinLen = 249, .flags = TOKEN_FLAGS_USER_CHANGE_USER_PIN };
    UserPINRules rules = { .known = YES };
    if ([NSProcessInfo.processInfo.arguments containsObject:@"-requireLetters"]) {
        rules.upper = rules.lower = rules.digit = rules.special = CK_TRUE;
    }
    return [[self alloc] initWithToken:&token details:&details rules:rules];
}
#endif
@end

// Здесь нет буферов PIN, их длин, атрибутов владельца или идентификаторов.
// Только стадия и ответ последнего значимого вызова, плюс два разрешения
// из уже прочитанных флагов. Полное поле flags не выводим – оно содержит
// в том числе сведения о заводских кодах. Файлы создаются только в Debug.
typedef struct {
    const char *step;
    CK_RV code;
    BOOL hasCode, hasPolicy, user, admin, protectedToken;
} PINTrace;

static CK_RV pinReply(PINTrace *trace, const char *step, CK_RV code) {
    if (trace) {
        trace->step = step;
        trace->code = code;
        trace->hasCode = YES;
    }
    return code;
}

// Неизвестный ответ сохраняем числом. Ошибка устройства, например,
// не равнозначна неверному PIN. Список основан на заголовках rtpkcs11ecp
// и https://dev.rutoken.ru/pages/viewpage.action?pageId=3178551.
static NSString *pinCode(CK_RV code) {
    NSString *name = nil;
#define PIN_RESULT(value) case value: name = @#value; break
    switch (code) {
        PIN_RESULT(CKR_OK);
        PIN_RESULT(CKR_ARGUMENTS_BAD);
        PIN_RESULT(CKR_CRYPTOKI_NOT_INITIALIZED);
        PIN_RESULT(CKR_DEVICE_ERROR);
        PIN_RESULT(CKR_DEVICE_MEMORY);
        PIN_RESULT(CKR_DEVICE_REMOVED);
        PIN_RESULT(CKR_FUNCTION_CANCELED);
        PIN_RESULT(CKR_FUNCTION_FAILED);
        PIN_RESULT(CKR_FUNCTION_NOT_SUPPORTED);
        PIN_RESULT(CKR_FUNCTION_REJECTED);
        PIN_RESULT(CKR_GENERAL_ERROR);
        PIN_RESULT(CKR_HOST_MEMORY);
        PIN_RESULT(CKR_PIN_INCORRECT);
        PIN_RESULT(CKR_PIN_INVALID);
        PIN_RESULT(CKR_PIN_LEN_RANGE);
        PIN_RESULT(CKR_PIN_LOCKED);
        PIN_RESULT(CKR_PIN_EXPIRED);
        PIN_RESULT(CKR_PIN_TOO_WEAK);
        PIN_RESULT(CKR_PIN_IN_HISTORY);
        PIN_RESULT(CKR_INAPPROPRIATE_PIN);
        PIN_RESULT(CKR_SESSION_CLOSED);
        PIN_RESULT(CKR_SESSION_HANDLE_INVALID);
        PIN_RESULT(CKR_SESSION_READ_ONLY);
        PIN_RESULT(CKR_TOKEN_WRITE_PROTECTED);
        PIN_RESULT(CKR_TOKEN_NOT_PRESENT);
        PIN_RESULT(CKR_USER_ALREADY_LOGGED_IN);
        PIN_RESULT(CKR_USER_ANOTHER_ALREADY_LOGGED_IN);
        PIN_RESULT(CKR_USER_NOT_LOGGED_IN);
        PIN_RESULT(CKR_USER_PIN_NOT_INITIALIZED);
        PIN_RESULT(CKR_VENDOR_INTERFACE_NOT_INITIALIZED);
        default: break;
    }
#undef PIN_RESULT
    NSString *hex = [NSString stringWithFormat:@"0x%08lX", (unsigned long)code];
    return name ? [NSString stringWithFormat:@"%@ (%@)", name, hex] : hex;
}

#if DEBUG
// Сохраняем две независимые последние операции. Чтение сведений после
// отказа не должно затереть код C_SetPIN. Результат чтения относится к
// отдельному касанию и не доказывает, какой PIN теперь действует.
static NSString *pinReport(PINTrace trace, BOOL usb, BOOL change, BOOL success) {
    NSString *transport = usb ? @"USB" : @"NFC";
    NSString *action = change ? @"Смена PIN" : @"Чтение сведений";
    NSString *step = trace.step ? [NSString stringWithUTF8String:trace.step] : @"Подключение";
    NSMutableString *report = [NSMutableString stringWithFormat:@"%@ · %@ · %@\n%@",
        action, transport, success ? @"успешно" : @"ошибка", step];
    if (trace.hasCode) [report appendFormat:@" · %@", pinCode(trace.code)];
    if (trace.hasPolicy) {
        NSString *policy = trace.user ? (trace.admin ? @"пользователь и администратор" : @"только пользователь")
                                      : (trace.admin ? @"только администратор" : @"нет разрешений");
        [report appendFormat:@"\nПраво смены PIN – %@", policy];
        if (trace.protectedToken) [report appendString:@"\nВключена защита от записи"];
    }
    if (trace.step && !strcmp(trace.step, "C_SetPIN"))
        [report appendString:@"\nВход пользователя выполнен"];
    else
        [report appendString:@"\nКоманда смены PIN не вызывалась"];
    return report;
}

#if TARGET_OS_IOS
// Локальный кэш закрыт при блокировке телефона и не попадает в резервные
// копии. Ошибка записи отчёта не должна отменять результат операции или
// вызывать её ещё раз. Не сохраняем NSError, журналы обмена и строки SDK.
static void savePINReport(PINTrace trace, BOOL usb, BOOL change, BOOL success) {
    NSURL *cache = [NSFileManager.defaultManager URLsForDirectory:NSCachesDirectory
                                                       inDomains:NSUserDomainMask].firstObject;
    NSURL *url = [cache URLByAppendingPathComponent:change ? @"pin-change.txt" : @"pin-read.txt"];
    NSString *version = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleVersion"];
    NSString *time = [[NSISO8601DateFormatter new] stringFromDate:NSDate.date];
    NSString *text = [NSString stringWithFormat:@"Сборка %@ · %@\n%@", version, time,
                      pinReport(trace, usb, change, success)];
    NSData *data = [text dataUsingEncoding:NSUTF8StringEncoding];
    if (![data writeToURL:url options:NSDataWritingAtomic | NSDataWritingFileProtectionComplete error:NULL])
        [NSFileManager.defaultManager removeItemAtURL:url error:NULL];
}
#endif
#endif

static RutokenInfo *inspectToken(CK_SLOT_ID slot, CK_SESSION_HANDLE policySession,
                                 PINTrace *trace, NSError **error) {
    CK_TOKEN_INFO token = {0};
    CK_TOKEN_INFO_EXTENDED details = { .ulSizeofThisStructure = sizeof details };
    // Счётчики попыток – отдельное расширение PKCS#11. Не подменяем их
    // типовыми значениями, если драйвер вернул только часть структуры.
    if (pinReply(trace, "C_GetTokenInfo", C_GetTokenInfo(slot, &token)) != CKR_OK ||
        pinReply(trace, "C_EX_GetTokenInfoExtended", C_EX_GetTokenInfoExtended(slot, &details)) != CKR_OK ||
        details.ulSizeofThisStructure < offsetof(CK_TOKEN_INFO_EXTENDED, serialNumber) + sizeof details.serialNumber ||
        !details.ulMaxUserRetryCount || details.ulUserRetryCountLeft > details.ulMaxUserRetryCount)
        return problem(error, NSLocalizedString(@"Не удалось прочитать сведения и число попыток. PIN не отправлен.", nil));
    if (trace) {
        trace->hasPolicy = YES;
        trace->user = !!(details.flags & TOKEN_FLAGS_USER_CHANGE_USER_PIN);
        trace->admin = !!(details.flags & TOKEN_FLAGS_ADMIN_CHANGE_USER_PIN);
        trace->protectedToken = !!(token.flags & CKF_WRITE_PROTECTED);
    }
    // Подсказка нужна только при открытии формы. При записи и чтении
    // остатка попыток после ошибки оставляем прежнее число команд.
    UserPINRules rules = policySession == CK_INVALID_HANDLE ? (UserPINRules){0} : readUserPINRules(policySession);
    return [[RutokenInfo alloc] initWithToken:&token details:&details rules:rules];
}

static NSString *pinChangeMessage(CK_SLOT_ID slot, RutokenInfo *expected, CK_RV rv) {
    switch (rv) {
        case CKR_PIN_INCORRECT: {
            // Только чтение после ошибки. При обрыве не вычитаем единицу
            // из старого счётчика – фактическое значение уже неизвестно.
            RutokenInfo *updated = inspectToken(slot, CK_INVALID_HANDLE, NULL, NULL);
            if (![updated.serial isEqualToString:expected.serial])
                return NSLocalizedString(@"Неверный текущий PIN. Проверьте число оставшихся попыток.", nil);
            if (!updated.remaining) return NSLocalizedString(@"PIN пользователя заблокирован. Обратитесь к администратору.", nil);
            return [NSString stringWithFormat:NSLocalizedString(@"Неверный текущий PIN. Осталось попыток – %lu из %lu.", nil),
                                    (unsigned long)updated.remaining, (unsigned long)updated.maximum];
        }
        case CKR_PIN_LOCKED: return NSLocalizedString(@"PIN пользователя заблокирован. Обратитесь к администратору.", nil);
        case CKR_PIN_IN_HISTORY: return NSLocalizedString(@"Этот PIN уже использовался. Выберите другой.", nil);
        case CKR_PIN_TOO_WEAK:
        case CKR_INAPPROPRIATE_PIN:
        case CKR_PIN_INVALID:
        case CKR_PIN_LEN_RANGE: return NSLocalizedString(@"Токен отклонил PIN. Проверьте длину и правила сложности.", nil);
        case CKR_TOKEN_WRITE_PROTECTED:
        case CKR_SESSION_READ_ONLY: return NSLocalizedString(@"Изменение PIN запрещено в этом сеансе.", nil);
        case CKR_FUNCTION_NOT_SUPPORTED:
            return NSLocalizedString(@"Смена PIN недоступна на этом подключении.", nil);
        case CKR_USER_NOT_LOGGED_IN:
            return NSLocalizedString(@"При смене PIN Рутокен не подтвердил вход пользователя. Команда не повторялась.", nil);
        case CKR_FUNCTION_REJECTED:
            return NSLocalizedString(@"Рутокен отклонил команду смены PIN. Проверьте права пользователя.", nil);
        default:
            // После отправки потеря связи не доказывает, что запись
            // не состоялась. Не повторять запрос и не пробовать оба PIN.
            return NSLocalizedString(@"Смена PIN не подтверждена. PIN мог измениться. Не пробуйте оба кода. Нажмите «Прочитать сведения», чтобы узнать остаток попыток без ввода PIN.", nil);
    }
}

static id pinChangeFailure(CK_SLOT_ID slot, RutokenInfo *expected, CK_RV rv, PINTrace *trace, NSError **error) {
    NSString *message = pinChangeMessage(slot, expected, rv);
    // В сообщении сохраняем точный ответ даже при недоступном кэше.
    // Ошибка CKR_DEVICE_ERROR неоднозначна. Отдельно указываем, если
    // совпало документированное условие «только пользователь».
    if (rv == CKR_DEVICE_ERROR && trace && trace->user && !trace->admin)
        message = [message stringByAppendingString:NSLocalizedString(@" Возможная причина – правило «только пользователь».", nil)];
    return problem(error, [NSString stringWithFormat:@"%@\nC_SetPIN · %@", message, pinCode(rv)]);
}

// На реальном Рутокене по NFC вызов C_SetPIN из R/W Public Session
// вернул CKR_USER_NOT_LOGGED_IN. Проверяем токен и счётчик до передачи
// текущего PIN. Даже при уже открытом сеансе администратора нельзя
// переходить к C_SetPIN – у команды нет явного параметра с ролью.
// https://dev.rutoken.ru/pages/viewpage.action?pageId=3178553
static id replaceUserPIN(CK_SLOT_ID slot, CK_SESSION_HANDLE session, RutokenInfo *expected,
                         NSMutableData *current, NSMutableData *replacement, PINTrace *trace, NSError **error) {
    RutokenInfo *actual = inspectToken(slot, CK_INVALID_HANDLE, trace, error);
    if (!actual) return nil;
    if (![actual.serial isEqualToString:expected.serial] || [actual.serial isEqualToString:@"0000000000000000"])
        return problem(error, NSLocalizedString(@"Не удалось подтвердить тот же Рутокен. PIN не отправлен.", nil));
    if (!actual.remaining) return problem(error, NSLocalizedString(@"PIN пользователя заблокирован. Обратитесь к администратору.", nil));
    if (!actual.userMayChange) return problem(error, NSLocalizedString(@"Токен не разрешает пользователю менять PIN.", nil));
    if (actual.remaining < expected.remaining)
        return problem(error, NSLocalizedString(@"Число попыток уменьшилось. Заново прочитайте сведения. PIN не отправлен.", nil));
    if (replacement.length < actual.minimumBytes || replacement.length > actual.maximumBytes)
        return problem(error, NSLocalizedString(@"Длина нового PIN не соответствует правилам токена. PIN не отправлен.", nil));
    CK_SESSION_INFO state = {0};
    if (pinReply(trace, "C_GetSessionInfo", C_GetSessionInfo(session, &state)) != CKR_OK ||
        state.state != CKS_RW_PUBLIC_SESSION || state.slotID != slot)
        return problem(error, NSLocalizedString(@"Сеанс смены PIN пользователя недоступен. PIN не отправлен.", nil));

    // Один C_Login с текущим PIN, без пробного вызова C_SetPIN и без
    // автоматического повтора. Успех переводит этот сеанс в R/W User
    // Functions. CKR_USER_ALREADY_LOGGED_IN не подтверждает введённый PIN.
    CK_RV login = pinReply(trace, "C_Login",
                           C_Login(session, CKU_USER, current.mutableBytes, current.length));
    if (login != CKR_OK) {
        NSString *reason;
        if (login == CKR_PIN_INCORRECT || login == CKR_PIN_LOCKED)
            reason = pinChangeMessage(slot, expected, login);
        else if (login == CKR_PIN_INVALID || login == CKR_PIN_LEN_RANGE)
            reason = NSLocalizedString(@"Рутокен отклонил формат текущего PIN.", nil);
        else
            reason = NSLocalizedString(@"Не удалось подтвердить вход пользователя.", nil);
        return problem(error, [NSString stringWithFormat:
            NSLocalizedString(@"%@ Команда смены PIN не отправлена.\nC_Login · %@", nil), reason, pinCode(login)]);
    }

    @try {
        // C_SetPIN требует оба буфера и после входа. Передаём тот же
        // текущий PIN и тот же дескриптор, не открывая второй сеанс.
        CK_RV rv = C_SetPIN(session, current.mutableBytes, current.length,
                           replacement.mutableBytes, replacement.length);
        pinReply(trace, "C_SetPIN", rv);
        if (rv == CKR_OK) return @YES;
        return pinChangeFailure(slot, expected, rv, trace, error);
    } @finally {
        // Выходим только после собственного успешного входа. Ошибку
        // выхода не превращаем в повтор записи и не затираем её ответ.
        // Внешний useCard закроет сеанс и при потере связи.
        C_Logout(session);
    }
}

static void wipePIN(NSMutableData *buffer) {
    [buffer resetBytesInRange:NSMakeRange(0, buffer.length)];
    buffer.length = 0;
}

// Только поток PKCS#11 продвигает операцию, а главный поток может её
// отменить до C_Login. Под блокировкой нет ни одного вызова SDK. Поэтому
// отмена очищает PIN сразу, даже если устройство долго отвечает на блок.
@interface SigningOperation ()
@property (atomic, readwrite) SigningStage stage;
@property (atomic, readwrite) NSUInteger processed;
@property (atomic, readwrite) NSUInteger fileIndex;
@property (nonatomic, readonly) NSMutableArray<NSData *> *results;
@property (atomic, readwrite) NSTimeInterval changedAt;
@property (atomic, readwrite) NSTimeInterval hashStartedAt;
@property (nonatomic, readonly) NSMutableData *buffer;
@property (nonatomic, readwrite) BOOL loginSucceeded;
@property (nonatomic, readwrite) BOOL pinRejected;
#if TARGET_OS_IOS || defined(TEST_SAVED_PIN)
@property (nonatomic, readwrite, strong) NSMutableData *verifiedPIN;
#endif
@end

@implementation SigningOperation
- (instancetype)initWithBuffer:(NSMutableData *)buffer usb:(BOOL)usb {
    return [self initWithBuffer:buffer usb:usb fastMode:NO];
}
- (instancetype)initWithBuffer:(NSMutableData *)buffer usb:(BOOL)usb fastMode:(BOOL)fastMode {
    if ((self = [super init])) {
        _fastMode = fastMode;
        _results = [NSMutableArray array];
        _usb = usb;
        _buffer = buffer;
        _stage = SigningStageConnecting;
        _changedAt = NSProcessInfo.processInfo.systemUptime;
    }
    return self;
}

- (NSArray<NSData *> *)detachedSignatures { return [self.results copy]; }

- (void)erase {
    @synchronized (self) {
        wipePIN(self.buffer);
    }
}

- (BOOL)cancel {
    @synchronized (self) {
        switch (self.stage) {
            case SigningStageConnecting:
            case SigningStageHashing:
            case SigningStageFinalizing:
                self.stage = SigningStageCancelled;
                self.changedAt = NSProcessInfo.processInfo.systemUptime;
                [self erase];
                return YES;
            default: return NO;
        }
    }
}

// В частности, переход к Login и отмена взаимоисключающие. Если победил
// Login, интерфейс не обещает отмену уже переданной токену операции.
- (BOOL)advance:(SigningStage)stage bytes:(NSUInteger)bytes {
    @synchronized (self) {
        if (self.stage == SigningStageCancelled) return NO;
        NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
        if (stage == SigningStageHashing && bytes == 0) self.hashStartedAt = now;
        self.processed = bytes;
        self.changedAt = now;
        self.stage = stage;
        return YES;
    }
}
@end

static BOOL stopped(NSError **error) {
    problem(error, NSLocalizedString(@"Операция отменена до отправки PIN. Документ не подписан.", nil));
    return NO;
}

static BOOL hashError(NSError **error, BOOL fast, NSString *part, CK_RV code) {
    // Показываем источник и код отказа без имени файла, его содержимого и PIN.
    // Повтор с другими параметрами изменил бы выбранный пользователем режим.
    NSString *reason = fast ? NSLocalizedString(@"Не удалось вычислить хеш на iPhone через библиотеку Рутокена.", nil)
                            : NSLocalizedString(@"Не удалось вычислить хеш файла на токене. Проверьте подключение.", nil);
    problem(error, [NSString stringWithFormat:NSLocalizedString(@"%@ PIN не отправлен.\n%@ · 0x%08lX", nil),
                    reason, part, (unsigned long)code]);
    return NO;
}

// У обоих режимов один механизм и один сеанс с тем же сертификатом.
// В rtpkcs11ecp способ расчёта различается параметрами C_DigestInit.
// В быстром режиме передаём DER OID ГОСТ Р 34.11-2012/256 (1.2.643.7.1.1.2.2)
// из примера производителя https://dev.rutoken.ru/pages/viewpage.action?pageId=257720492.
// В обычном режиме оставляем NULL и дополнительно требуем поддержку CKF_HW.
// К моменту C_Login хеширование должно успешно завершиться в выбранном режиме.
static BOOL digestPDF(CK_SLOT_ID slot, CK_SESSION_HANDLE session, NSData *pdf,
                      SigningOperation *operation, unsigned char digest[32], NSError **error) {
    if (![operation advance:SigningStageHashing bytes:0]) return stopped(error);
    BOOL fast = operation.fastMode;
    CK_BYTE oid[] = {0x06, 0x08, 0x2A, 0x85, 0x03, 0x07, 0x01, 0x01, 0x02, 0x02};
    CK_MECHANISM mechanism = {CKM_GOSTR3411_12_256, fast ? oid : NULL, fast ? sizeof oid : 0};
    CK_MECHANISM_INFO info;
    CK_RV rv = C_GetMechanismInfo(slot, mechanism.mechanism, &info);
    if (rv != CKR_OK) return hashError(error, fast, @"C_GetMechanismInfo", rv);
    if (!(info.flags & CKF_DIGEST) || (!fast && !(info.flags & CKF_HW))) {
        problem(error, fast ? NSLocalizedString(@"В этом сеансе недоступно хеширование ГОСТ 2012/256. PIN не отправлен.", nil)
                            : NSLocalizedString(@"На этом токене недоступно аппаратное хеширование ГОСТ 2012/256.", nil));
        return NO;
    }
    if (operation.stage == SigningStageCancelled) return stopped(error);
    rv = C_DigestInit(session, &mechanism);
    if (rv != CKR_OK) return hashError(error, fast, @"C_DigestInit", rv);
    CK_ULONG count = 32;
    // На iPhone блоки по 256 КиБ позволяют обновлять прогресс и отменять
    // вычисление между вызовами SDK даже при NFC. Для аппаратного USB
    // сохраняем блоки по 4 КиБ. Новый сеанс для каждого блока не нужен.
    const NSUInteger chunk = fast ? 256 * 1024 : 4096;
    if ((fast || operation.usb) && pdf.length > chunk) {
        const uint8_t *source = pdf.bytes;
        NSUInteger offset = 0;
        while (offset < pdf.length) {
            if (operation.stage == SigningStageCancelled) return stopped(error);
            NSUInteger length = MIN(chunk, pdf.length - offset);
            rv = C_DigestUpdate(session, (CK_BYTE_PTR)(source + offset), length);
            if (rv != CKR_OK) return hashError(error, fast, @"C_DigestUpdate", rv);
            offset += length;
            if (![operation advance:SigningStageHashing bytes:offset]) return stopped(error);
        }
        if (![operation advance:SigningStageFinalizing bytes:pdf.length]) return stopped(error);
        rv = C_DigestFinal(session, digest, &count);
        if (rv != CKR_OK) return hashError(error, fast, @"C_DigestFinal", rv);
    } else {
        // Однократный вызов для аппаратного NFC и коротких файлов.
        if (operation.stage == SigningStageCancelled) return stopped(error);
        // При нулевой длине NSData может вернуть NULL, а PKCS#11
        // ожидает указатель даже для пустого сообщения.
        CK_BYTE empty = 0;
        rv = C_Digest(session, pdf.length ? (CK_BYTE_PTR)pdf.bytes : &empty, pdf.length, digest, &count);
        if (rv != CKR_OK) return hashError(error, fast, @"C_Digest", rv);
    }
    if (count != 32) {
        problem(error, NSLocalizedString(@"Библиотека вернула хеш неожиданной длины. PIN не отправлен.", nil));
        return NO;
    }
    return YES;
}

#if TOKEN_BENCHMARK
// Одно подключение даёт две точки для каждого способа обработки.
// Сравниваем разные объёмы, чтобы отличить постоянные расходы инициализации
// от стоимости передачи. Для USB берём как минимум два полных блока по 4 КиБ.
// Замер выполняет только digestPDF. Вход, поиск ключей и подпись ему не нужны.
static NSArray<NSDictionary *> *measureDigests(CK_SLOT_ID slot, CK_SESSION_HANDLE session, BOOL usb) {
    NSMutableArray *results = [NSMutableArray array];
    for (unsigned mode = 0; mode < 2; mode++) {
        BOOL fast = mode == 0;
        for (unsigned step = 0; step < 2; step++) {
            NSUInteger length = fast ? (step ? 8 * 1024 * 1024 : 1024 * 1024)
                                     : (step ? 32 * 1024 : 8 * 1024);
            // Буфер одинаков на всех запусках. Создание и заполнение не включаем в замер.
            NSMutableData *input = [NSMutableData dataWithLength:length];
            memset(input.mutableBytes, 0x5a, length);
            SigningOperation *op = [[SigningOperation alloc] initWithBuffer:[NSMutableData data]
                                                                           usb:usb fastMode:fast];
            unsigned char hash[32];
            NSError *failure = nil;
            NSTimeInterval start = NSProcessInfo.processInfo.systemUptime;
            BOOL ok = digestPDF(slot, session, input, op, hash, &failure);
            NSTimeInterval elapsed = NSProcessInfo.processInfo.systemUptime - start;
            // Записываем только технические показатели синтетического задания.
            // Тексты ошибок digestPDF составлены из имени операции и кода SDK.
            [results addObject:@{@"iphone": @(fast), @"bytes": @(length),
                                 @"seconds": @(elapsed), @"ok": @(ok),
                                 @"error": ok ? @"" : (failure.localizedDescription ?: @"Ошибка расчёта")}];
            // При отказе короткой пробы не повторяем её с бо́льшим объёмом.
            if (!ok) break;
        }
    }
    return results;
}
#endif

// Список фиксируется на экране подтверждения. Сначала получаем отдельный
// хеш каждого файла. При обрыве или отмене на этом этапе PIN не уходит,
// ни одной подписи нет. На вход к ключу передаём только готовые хеши.
typedef id (^SignDigests)(NSArray<NSData *> *, NSError **);

static id withFileDigests(CK_SLOT_ID slot, CK_SESSION_HANDLE session, NSArray<NSData *> *files,
                          SigningOperation *operation, SignDigests sign, NSError **error) {
    NSMutableArray<NSData *> *digests = [NSMutableArray arrayWithCapacity:files.count];
    for (NSData *file in files) {
        operation.fileIndex = digests.count;
        unsigned char digest[32];
        if (!digestPDF(slot, session, file, operation, digest, error)) return nil;
        [digests addObject:[NSData dataWithBytes:digest length:sizeof digest]];
    }
    if (![operation advance:SigningStageLogin bytes:files.lastObject.length]) {
        stopped(error);
        return nil;
    }
    // Одна авторизация за сеанс. Если ключ требует отдельного подтверждения
    // на каждую операцию, не пытаемся угадать причину отказа и повторить вход.
    CK_RV rv = C_Login(session, CKU_USER, operation.buffer.mutableBytes, operation.buffer.length);
#if TARGET_OS_IOS || defined(TEST_SAVED_PIN)
    // Только по явному выбору пользователя и после единственного успешного входа.
    // Запись в Keychain отложена до закрытия NFC/USB. Ответ на C_Login уже
    // получен, а потеря связи или ошибка подписи не приведут к повторному входу.
    if (rv == CKR_OK && operation.rememberPIN)
        operation.verifiedPIN = [operation.buffer mutableCopy];
#endif
    [operation erase];
    // Запоминаем ответ единственного входа, пока ошибки поиска ключа или
    // подписи ещё не могли подменить его. При потере связи оба признака
    // ложны. Повторный вход для уточнения потратил бы ещё одну попытку.
    operation.loginSucceeded = rv == CKR_OK;
    operation.pinRejected = rv == CKR_PIN_INCORRECT || rv == CKR_PIN_LOCKED ||
                            rv == CKR_PIN_INVALID || rv == CKR_PIN_LEN_RANGE || rv == CKR_PIN_EXPIRED;
    if (rv == CKR_PIN_LOCKED) return problem(error, NSLocalizedString(@"PIN заблокирован. Обратитесь к администратору токена.", nil));
    if (rv == CKR_PIN_INCORRECT || rv == CKR_PIN_INVALID || rv == CKR_PIN_LEN_RANGE)
        return problem(error, NSLocalizedString(@"Неверный PIN. Число попыток ограничено. Проверьте PIN перед повтором.", nil));
    if (rv != CKR_OK) return problem(error, NSLocalizedString(@"Не удалось войти на токен. Проверьте подключение и состояние PIN.", nil));
    @try {
        operation.fileIndex = 0;
        [operation advance:SigningStageSigning bytes:0];
        return sign(digests, error);
    } @finally {
        [operation advance:SigningStageClosing bytes:0];
        C_Logout(session);
    }
}

// На каждый хеш создаётся новый CMS. В списке результатов нет пропусков.
// Если токен перестал отвечать, завершаем сеанс. Уже полученные ответы
// доступны для проверки по исходному индексу и не требуют новой подписи.
static id signInOrder(NSArray<NSData *> *digests, SigningOperation *operation,
                      NSData *(^makeSignature)(NSData *), NSError **error) {
    for (NSData *digest in digests) {
        operation.fileIndex = operation.results.count;
        NSData *signature = makeSignature(digest);
        if (!signature) return problem(error, NSLocalizedString(@"Не удалось получить подпись. Проверьте связь с Рутокеном и настройки ключа.", nil));
        [operation.results addObject:signature];
    }
    return @YES;
}

static id signFiles(CK_SLOT_ID slot, CK_SESSION_HANDLE session, NSArray<NSData *> *files,
                     Certificate *cert, NSData *keyID, CK_OBJECT_HANDLE pub,
                     SigningOperation *operation, NSError **error) {
    if (!cert.current) return problem(error, NSLocalizedString(@"Срок действия сертификата не подходит для подписания.", nil));
    return withFileDigests(slot, session, files, operation, ^id(NSArray<NSData *> *digests, NSError **failure) {
        NSArray *keys = objects(session, CKO_PRIVATE_KEY, CKA_ID, keyID);
        if (!keys) return lost(failure);
        if (keys.count != 1) return problem(failure, NSLocalizedString(@"Не удалось однозначно выбрать закрытый ключ сертификата.", nil));
        CK_FUNCTION_LIST_PTR api = NULL;
        if (C_GetFunctionList(&api) != CKR_OK) return lost(failure);
        // Дескриптор ключа действует до выхода. Владельцем сеанса остаётся
        // useCard. Ни PIN, ни закрытый ключ не копируются для следующего файла.
        rt_eng_p11_session *wrapper = rt_eng_p11_session_wrap(api, session, 0, NULL);
        if (!wrapper) return lost(failure);
        EVP_PKEY *key = rt_eng_p11_key_pair_wrap(wrapper, [keys.firstObject unsignedLongValue], pub);
        const unsigned char *bytes = cert.der.bytes;
        X509 *x509 = d2i_X509(NULL, &bytes, (long)cert.der.length);
        const EVP_MD *md = EVP_get_digestbynid(NID_id_GostR3411_2012_256);
        @try {
            if (!x509 || !key || !md || X509_check_private_key(x509, key) != 1)
                return problem(failure, NSLocalizedString(@"Не удалось сопоставить ключ с сертификатом.", nil));
            return signInOrder(digests, operation, ^NSData *(NSData *digest) {
                return DetachedSignature(x509, key, md, digest.bytes, (unsigned int)digest.length);
            }, failure);
        } @finally {
            X509_free(x509);
            EVP_PKEY_free(key);
            rt_eng_p11_session_free(wrapper);
        }
    }, error);
}

static id process(CK_SLOT_ID slot, CK_SESSION_HANDLE session, NSArray<NSData *> *files, Certificate *selected,
                  SigningOperation *operation, NSError **error) {
    // Номер читаем один раз на весь список в текущем сеансе USB или NFC.
    // При недоступном номере сертификаты доступны для ручного ввода PIN.
    // Для привязанного PIN заново сверяем носитель до передачи документов
    // и входа. Один и тот же сертификат может быть на двух устройствах.
    NSString *expected = operation.expectedTokenSerial;
    NSString *tokenSerial = nil;
    RutokenInfo *identity = nil;
    if (!selected || expected) {
        identity = inspectToken(slot, CK_INVALID_HANDLE, NULL, NULL);
        NSString *serial = identity.serial;
        if (serial.length && ![serial isEqualToString:@"0000000000000000"]) tokenSerial = serial;
        if (expected && ![tokenSerial isEqualToString:expected])
            return problem(error, NSLocalizedString(@"Не удалось подтвердить тот же Рутокен. PIN не отправлен.", nil));
    }
#if TARGET_OS_IOS || defined(TEST_SAVED_PIN)
    // Повторно читаем счётчик при втором касании. Между выбором сертификата
    // и этой сессией попытку могло израсходовать другое приложение.
    if (operation.usingSavedPIN && (!expected.length || identity.remaining <= 1))
        return problem(error, NSLocalizedString(@"Сохранённый PIN не отправлен. Проверьте число попыток и введите PIN вручную.", nil));
#endif
    NSMutableArray *certificates = [NSMutableArray array];
    NSArray *handles = objects(session, CKO_CERTIFICATE, 0, nil);
    if (!handles) return lost(error);
    for (NSNumber *number in handles) {
        NSData *der = attribute(session, number.unsignedLongValue, CKA_VALUE);
        if (!der) return lost(error);
        // Сопоставляем все байты сертификата до авторизации. При втором
        // касании может быть предъявлен другой токен с похожим именем.
        if (selected && ![der isEqualToData:selected.der]) continue;
        Certificate *cert = [[Certificate alloc] initWithDER:der];
        if (!cert) continue;
        NSData *keyID = attribute(session, number.unsignedLongValue, CKA_ID);
        if (!keyID.length) continue;
        NSArray<NSNumber *> *keys = objects(session, CKO_PUBLIC_KEY, CKA_ID, keyID);
        if (!keys) return lost(error);
        if (keys.count != 1) continue;
        if (selected) return signFiles(slot, session, files, cert, keyID, keys.firstObject.unsignedLongValue, operation, error);
        cert.tokenSerial = tokenSerial;
#if TARGET_OS_IOS || defined(TEST_SAVED_PIN)
        cert.remainingPINAttempts = identity.remaining;
#endif
        [certificates addObject:cert];
    }
    if (selected) return problem(error, NSLocalizedString(@"Выбранного сертификата с ключом на этом токене нет. PIN не передан.", nil));
    if (!certificates.count) return problem(error, NSLocalizedString(@"Нет сертификатов подписи ГОСТ 2012/256 с открытым ключом PKCS#11.", nil));
    return certificates;
}

#if TARGET_OS_IOS || (TARGET_OS_OSX && defined(PODPIS_MAC))
// Одна сессия и одно действие за контакт. Чтению, подписи и смене PIN
// нужны одинаковые выбор транспорта, завершение NFC и закрытие дескрипторов.
typedef id (^CardAction)(CK_SLOT_ID, CK_SESSION_HANDLE, NSError **);
#if !TARGET_OS_SIMULATOR
static id useCard(BOOL usb, BOOL readWrite, CardAction action, NSError **error) {
#if TARGET_OS_OSX
    NSString *missing = @"Рутокен не найден. Подключите устройство к Mac по USB и повторите.";
#else
    NSString *missing = usb ? NSLocalizedString(@"Не найден Рутокен USB. Подключите его к разблокированному iPhone и повторите.", nil)
                            : NSLocalizedString(@"Нет связи с Рутокеном. Держите его у верхнего края iPhone.", nil);
#endif
    CK_ULONG count = 0;
    if (C_GetSlotList(CK_TRUE, NULL, &count) != CKR_OK || !count) return problem(error, missing);
    NSMutableData *buffer = [NSMutableData dataWithLength:count * sizeof(CK_SLOT_ID)];
    CK_SLOT_ID *slots = buffer.mutableBytes;
    if (C_GetSlotList(CK_TRUE, slots, &count) != CKR_OK) return lost(error);
    for (CK_ULONG i = 0; i < count; ++i) {
        CK_SESSION_HANDLE s;
        CK_FLAGS flags = CKF_SERIAL_SESSION | (readWrite ? CKF_RW_SESSION : 0);
        if (C_OpenSession(slots[i], flags, NULL, NULL, &s) != CKR_OK) continue;
        @try {
            // Не используем соседний интерфейс при отказе нужного.
            if (matchesSession(s, usb)) return action(slots[i], s, error);
        } @finally { C_CloseSession(s); }
    }
    return problem(error, missing);
}
#endif

static id contact(BOOL usb, BOOL readWrite, NSString *success, CardAction action, NSError **error) {
#if TARGET_OS_OSX
    // На компьютере PC/SC предоставляется самой macOS. Библиотека PKCS#11
    // находит считыватели через неё, без RtPcsc и команд Core NFC.
    // Повторно проверяем текущий интерфейс в useCard, прежде чем передать PIN.
    if (!usb) return problem(error, @"Подключите Рутокен к Mac по USB.");
    if (!initializeLibraries()) return problem(error, @"Не удалось загрузить библиотеки Рутокена.");
    return useCard(YES, readWrite, action, error);
#elif TARGET_OS_SIMULATOR
    return problem(error, NSLocalizedString(@"Для работы с токеном по USB или NFC нужен физический iPhone.", nil));
#else
    SCARDCONTEXT context;
    if (SCardEstablishContext(SCARD_SCOPE_USER, NULL, NULL, &context) != SCARD_S_SUCCESS)
        return problem(error, NSLocalizedString(@"Не удалось запустить службу Рутокена.", nil));
    @try {
        if (!initializeLibraries()) return problem(error, NSLocalizedString(@"Не удалось загрузить библиотеки Рутокена.", nil));
        // Для проводного Рутокена RtPcsc публикует слот без START_NFC.
        // C_GetSlotList и проверка активного интерфейса идут тем же путём,
        // что и у NFC. При отсутствии USB нельзя отправлять PIN по NFC.
        if (usb) return useCard(YES, readWrite, action, error);
        DWORD size = 0;
        if (SCardListReadersA(context, NULL, NULL, &size) != SCARD_S_SUCCESS) return lost(error);
        NSMutableData *names = [NSMutableData dataWithLength:size];
        if (SCardListReadersA(context, NULL, names.mutableBytes, &size) != SCARD_S_SUCCESS) return lost(error);
        for (const char *name = names.bytes; name && *name; name += strlen(name)+1) {
            SCARDHANDLE handle;
            DWORD proto = 0;
            if (SCardConnectA(context, name, SCARD_SHARE_DIRECT, 0, &handle, &proto) != SCARD_S_SUCCESS) continue;
            BOOL started = NO;
            id result = nil;
            @try {
                uint8_t type = 0;
                DWORD len = sizeof type;
                if (SCardGetAttrib(handle, SCARD_ATTR_VENDOR_IFD_TYPE, &type, &len) != SCARD_S_SUCCESS ||
                    type != RUTOKEN_NFC_TYPE) continue;
                LONG status = startRutokenNFC(handle);
                if (status != SCARD_S_SUCCESS) return problem(error, nfcStartError(status));
                started = YES;
                SCARD_READERSTATE_A state = { .szReader = name, .dwCurrentState = SCARD_STATE_EMPTY };
                do {
                    if (SCardGetStatusChangeA(context, INFINITE, &state, 1) != SCARD_S_SUCCESS) return lost(error);
                } while (state.dwEventState == SCARD_STATE_EMPTY);
                if (!(state.dwEventState & SCARD_STATE_PRESENT) || (state.dwEventState & SCARD_STATE_MUTE)) {
                    uint8_t reason = RUTOKEN_NFC_STOP_REASON_UNKNOWN;
                    DWORD returned = 0;
                    LONG stopStatus = SCardControl(handle, RUTOKEN_CONTROL_CODE_LAST_NFC_STOP_REASON,
                                                   NULL, 0, &reason, sizeof reason, &returned);
                    if (stopStatus != SCARD_S_SUCCESS || returned != sizeof reason) return lost(error);
                    return problem(error, nfcStopError(reason));
                }
                result = useCard(NO, readWrite, action, error);
                return result;
            } @finally {
                if (started) {
                    NSString *message = result ? success : NSLocalizedString(@"Операция прервана", nil);
                    SCardControl(handle, result ? RUTOKEN_CONTROL_CODE_STOP_NFC : RUTOKEN_CONTROL_CODE_STOP_NFC_WITH_ERROR,
                                 message.UTF8String, (DWORD)[message lengthOfBytesUsingEncoding:NSUTF8StringEncoding], NULL, 0, NULL);
                }
                SCardDisconnect(handle, SCARD_LEAVE_CARD);
            }
        }
        return problem(error, NSLocalizedString(@"iPhone не предоставил доступ к NFC-считывателю.", nil));
    } @finally { SCardReleaseContext(context); }
#endif
}

@implementation Token
#if TOKEN_BENCHMARK
+ (NSData *)measureHashViaUSB:(BOOL)usb error:(NSError **)error {
    // Для программного механизма библиотеке нужен сеанс RW. Ни один вызов
    // в measureDigests не записывает объекты на устройство и не запрашивает PIN.
    NSArray *rows = contact(usb, YES, @"Замер завершён", ^id(CK_SLOT_ID slot, CK_SESSION_HANDLE s, NSError **err) {
        return measureDigests(slot, s, usb);
    }, error);
    if (!rows) return nil;
    return [NSJSONSerialization dataWithJSONObject:@{@"usb": @(usb), @"samples": rows}
                                          options:NSJSONWritingPrettyPrinted error:error];
}
#endif

+ (RutokenInfo *)infoViaUSB:(BOOL)usb error:(NSError **)error {
    __block PINTrace trace = {0};
    RutokenInfo *info = contact(usb, NO, NSLocalizedString(@"Сведения прочитаны", nil), ^id(CK_SLOT_ID slot, CK_SESSION_HANDLE s, NSError **err) {
        return inspectToken(slot, s, &trace, err);
    }, error);
#if DEBUG && TARGET_OS_IOS
    savePINReport(trace, usb, NO, info != nil);
#endif
    return info;
}

+ (BOOL)changeUserPIN:(NSMutableData *)current replacement:(NSMutableData *)replacement
             expected:(RutokenInfo *)expected usb:(BOOL)usb error:(NSError **)error {
    __block PINTrace trace = {0};
    BOOL success = NO;
    @try {
        success = contact(usb, YES, NSLocalizedString(@"PIN пользователя изменён", nil), ^id(CK_SLOT_ID slot, CK_SESSION_HANDLE s, NSError **err) {
            return replaceUserPIN(slot, s, expected, current, replacement, &trace, err);
        }, error) != nil;
    } @finally {
        // В том числе при отмене NFC или ошибке открытия слота.
        wipePIN(current);
        wipePIN(replacement);
    }
#if DEBUG && TARGET_OS_IOS
    // К этому моменту сеанс закрыт, оба буфера уже очищены.
    savePINReport(trace, usb, YES, success);
#endif
    return success;
}

+ (NSArray<Certificate *> *)readCertificatesViaUSB:(BOOL)usb error:(NSError **)error {
    return contact(usb, NO, NSLocalizedString(@"Сертификат прочитан", nil), ^id(CK_SLOT_ID slot, CK_SESSION_HANDLE s, NSError **err) {
        return process(slot, s, nil, nil, nil, err);
    }, error);
}
+ (BOOL)sign:(NSArray<NSData *> *)files certificate:(Certificate *)cert
      operation:(SigningOperation *)operation error:(NSError **)error {
    @try {
        // Проверка CMS принимает int. Весь набор должен быть пригоден для
        // последующей проверки до того, как будет создана первая подпись.
        for (NSData *file in files) {
            if (file.length > INT_MAX) {
                problem(error, NSLocalizedString(@"Файл слишком велик для проверки целиком.", nil));
                return NO;
            }
        }
        if (operation.stage == SigningStageCancelled) return stopped(error);
        // Сеанс чтения и записи для программного C_DigestInit требуется
        // по инструкции Рутокена (pageId=13795364). Открываем его один раз.
        NSString *message = files.count == 1 ? NSLocalizedString(@"Подпись создана", nil) : NSLocalizedString(@"Подписи созданы", nil);
        id result = contact(operation.usb, operation.fastMode, message, ^id(CK_SLOT_ID slot, CK_SESSION_HANDLE s, NSError **err) {
            return process(slot, s, files, cert, operation, err);
        }, error);
        if (operation.stage == SigningStageCancelled) return stopped(error);
        if (operation.results.count) [operation advance:SigningStageChecking bytes:0];
        return result != nil;
    } @finally {
        [operation erase];
    }
}
+ (NSData *)attach:(NSData *)signature original:(NSData *)file error:(NSError **)error {
    return AttachedSignature(signature, file) ?: problem(error, NSLocalizedString(@"Подпись получена, но вложить файл в .sig не удалось.", nil));
}
@end
#endif
