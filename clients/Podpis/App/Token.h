#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN

// В интерфейс передаём открытые данные сертификата. Дескрипторы PKCS#11
// действуют только в пределах одного контакта и не покидают Token.m.
@interface Certificate : NSObject
@property (nonatomic, readonly, copy) NSData *der;
@property (nonatomic, readonly, copy) NSString *owner;
@property (nonatomic, readonly, copy) NSString *issuer;
@property (nonatomic, readonly, copy) NSString *validFrom;
@property (nonatomic, readonly, copy) NSString *expires;
// Точный момент notAfter для отображения и планирования в часовом поясе iPhone.
@property (nonatomic, readonly, copy) NSDate *expiresAt;
@property (nonatomic, readonly, copy) NSString *person;
@property (nonatomic, readonly, copy) NSString *serial;
// serial принадлежит сертификату, tokenSerial – физическому носителю.
// У сертификата из файла .sig и при недоступном номере устройства здесь nil.
@property (nonatomic, readonly, copy, nullable) NSString *tokenSerial;
#if TARGET_OS_IOS || defined(TEST_SAVED_PIN)
@property (nonatomic, readonly) NSUInteger remainingPINAttempts;
#endif
@property (nonatomic, readonly) BOOL current;
@end

// Один объект на одно подтверждение. Читаем прогресс независимо от очереди
// PKCS#11, чтобы даже при долгом ответе устройства интерфейс оставался живым.
typedef NS_ENUM(NSInteger, SigningStage) {
    SigningStageConnecting, SigningStageHashing, SigningStageFinalizing,
    SigningStageLogin, SigningStageSigning, SigningStageClosing,
    SigningStageChecking, SigningStageCancelled
};

@interface SigningOperation : NSObject
- (instancetype)initWithBuffer:(NSMutableData *)buffer usb:(BOOL)usb;
- (instancetype)initWithBuffer:(NSMutableData *)buffer usb:(BOOL)usb fastMode:(BOOL)fastMode;
@property (nonatomic, readonly) BOOL fastMode;
@property (atomic, readonly) SigningStage stage;
@property (atomic, readonly) NSUInteger processed;
// Индекс текущего файла виден интерфейсу. Подписи читаются только после
// завершения вызова sign на той же последовательной очереди, даже при обрыве.
@property (atomic, readonly) NSUInteger fileIndex;
@property (nonatomic, readonly, copy) NSArray<NSData *> *detachedSignatures;
@property (atomic, readonly) NSTimeInterval changedAt;
// Отсчёт начинается с обработки файла, без ожидания касания NFC и чтения сертификата.
@property (atomic, readonly) NSTimeInterval hashStartedAt;
@property (nonatomic, readonly) BOOL usb;
// Задаётся до запуска операции. При вводе вручную без привязки к носителю
// nil оставляет стандартную проверку сертификата и соответствия ключа.
@property (nonatomic, copy, nullable) NSString *expectedTokenSerial;
// Читаются после завершения sign. Отказ устройства после успешного входа
// и обрыв без ответа на C_Login не означают, что введён неверный PIN.
@property (nonatomic, readonly) BOOL loginSucceeded;
@property (nonatomic, readonly) BOOL pinRejected;
#if TARGET_OS_IOS || defined(TEST_SAVED_PIN)
// Последнюю попытку нельзя расходовать ранее сохранённым кодом. При ручном
// вводе владелец видит предупреждение и сохраняет возможность войти.
@property (nonatomic) BOOL usingSavedPIN;
@property (nonatomic) BOOL rememberPIN;
@property (nonatomic, readonly, nullable) NSMutableData *verifiedPIN;
#endif
- (BOOL)cancel;
@end

// Снимок при чтении. Сессия закрывается до ввода PIN, поэтому при записи
// заново получаем номер, права и число попыток именно у подключённого токена.
@interface RutokenInfo : NSObject
@property (nonatomic, readonly, copy) NSString *model;
@property (nonatomic, readonly, copy) NSString *serial;
@property (nonatomic, readonly, copy) NSString *firmware;
@property (nonatomic, readonly) NSUInteger remaining;
@property (nonatomic, readonly) NSUInteger maximum;
@property (nonatomic, readonly) NSUInteger minimumBytes;
@property (nonatomic, readonly) NSUInteger maximumBytes;
@property (nonatomic, readonly) BOOL userMayChange;
// Условия для нового PIN. Они относятся к пользователю, даже если
// у администратора этого же устройства другие правила.
@property (nonatomic, readonly, copy) NSString *pinGuidance;
#if DEBUG && TARGET_OS_SIMULATOR
+ (instancetype)fixture;
#endif
@end

@interface Token : NSObject
#if TOKEN_BENCHMARK
// Только для разовой сборки замеров. Интерфейс не принимает документ, PIN или ключ.
+ (nullable NSData *)measureHashViaUSB:(BOOL)usb error:(NSError **)error
    NS_SWIFT_NAME(measureHash(usb:));
#endif
+ (nullable RutokenInfo *)infoViaUSB:(BOOL)usb error:(NSError **)error
    NS_SWIFT_NAME(info(usb:));
// Оба изменяемых буфера принадлежат этой команде. После неё они пусты.
+ (BOOL)changeUserPIN:(NSMutableData *)current replacement:(NSMutableData *)replacement
             expected:(RutokenInfo *)expected usb:(BOOL)usb error:(NSError **)error
    NS_SWIFT_NAME(changePIN(_:replacement:expected:usb:));
+ (nullable NSArray<Certificate *> *)readCertificatesViaUSB:(BOOL)usb error:(NSError **)error
    NS_SWIFT_NAME(read(usb:));
// Один контакт, один вход, подписи идут в порядке списка.
+ (BOOL)sign:(NSArray<NSData *> *)files certificate:(Certificate *)cert
      operation:(SigningOperation *)operation error:(NSError **)error
    NS_SWIFT_NAME(sign(_:certificate:operation:));
// Упаковка не обращается к ключу и происходит уже после закрытия сеанса.
+ (nullable NSData *)attach:(NSData *)signature original:(NSData *)file error:(NSError **)error
    NS_SWIFT_NAME(attach(_:original:));
@end

// Доверие к УЦ и статус по спискам не подменяют проверку байтов документа.
// Объект создаётся только при верной подписи и привязке сертификата.
@interface Verification : NSObject
@property (nonatomic, readonly) Certificate *certificate;
@property (nonatomic, readonly, nullable) NSDate *declaredTime;
@property (nonatomic, readonly) BOOL chainValid;
@property (nonatomic, readonly) BOOL listsChecked;
@property (nonatomic, readonly) BOOL revoked;
@property (nonatomic, readonly, nullable) NSDate *listsUntil;
@property (nonatomic, readonly, nullable) NSDate *listDate;
// nil означает отсоединённую подпись. Для подписанного пустого файла
// возвращается объект NSData длины 0 только после проверки CMS и ESS.
@property (nonatomic, readonly, nullable) NSData *embeddedContent;
+ (nullable instancetype)verifyPDF:(nullable NSData *)pdf signature:(NSData *)signature
                          expected:(nullable Certificate *)expected
                             trust:(NSURL *)trust cache:(NSURL *)cache error:(NSError **)error
    NS_SWIFT_NAME(check(_:signature:expected:trust:cache:));
#if TARGET_OS_OSX
// Настройки показывают срок локальных данных без выбора документа и без сети.
+ (nullable NSDate *)listsValidUntilWithTrust:(NSURL *)trust cache:(NSURL *)cache
    NS_SWIFT_NAME(listsValidUntil(trust:cache:));
#endif
// При обновлении принимаются только подписанные полные списки известных УЦ.
+ (BOOL)installList:(NSData *)data issuer:(NSString *)issuer
              trust:(NSURL *)trust cache:(NSURL *)cache error:(NSError **)error
    NS_SWIFT_NAME(install(_:issuer:trust:cache:));
@end
NS_ASSUME_NONNULL_END
