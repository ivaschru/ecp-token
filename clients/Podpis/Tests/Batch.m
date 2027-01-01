#define TEST_SAVED_PIN 1
// Проверяем общую границу входа и отказа. Вместо ключа — синтетическая
// функция, которая возвращает номер исходного документа. Реальный CAdES
// проверяется отдельно в Gost.m. Подключать токен для теста не нужно.
#define C_GetMechanismInfo BatchInfo
#define C_DigestInit BatchInit
#define C_Digest BatchHash
#define C_Login BatchLogin
#define C_Logout BatchLogout
#import "../App/Token.m"
#include <assert.h>

typedef NS_ENUM(unsigned, Scenario) { Good, HashLost, Cancel, LoginDenied, SignLost };
static unsigned hashes, logins, signs, logouts;
static Scenario scenario;
static SigningOperation *job;

CK_RV BatchInfo(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info) {
    info->flags = CKF_HW | CKF_DIGEST;
    return CKR_OK;
}
CK_RV BatchInit(CK_SESSION_HANDLE s, CK_MECHANISM_PTR mechanism) {
    assert(!logins && !!mechanism->pParameter == job.fastMode);
    return CKR_OK;
}
CK_RV BatchHash(CK_SESSION_HANDLE s, CK_BYTE_PTR data, CK_ULONG length,
                CK_BYTE_PTR digest, CK_ULONG_PTR count) {
    assert(s == 5 && !logins && length == 1 && job.fileIndex == hashes);
    assert(*data == ++hashes && *count == 32);
    if (hashes == 2 && scenario == HashLost) return CKR_DEVICE_REMOVED;
    if (hashes == 2 && scenario == Cancel) assert([job cancel]);
    memset(digest, *data, *count);
    return CKR_OK;
}
CK_RV BatchLogin(CK_SESSION_HANDLE s, CK_USER_TYPE type, CK_UTF8CHAR_PTR pin, CK_ULONG length) {
    assert(s == 5 && hashes == 3 && ++logins == 1 && length == 6);
    return scenario == LoginDenied ? CKR_PIN_INCORRECT : CKR_OK;
}
CK_RV BatchLogout(CK_SESSION_HANDLE s) {
    assert(logins == 1 && ++logouts == 1 && job.buffer.length == 0);
    return CKR_OK;
}

static void test(Scenario mode, BOOL usb, BOOL fast) {
    scenario = mode;
    hashes = logins = signs = logouts = 0;
    job = [[SigningOperation alloc] initWithBuffer:[NSMutableData dataWithLength:6] usb:usb fastMode:fast];
    // Для каждого режима проверяем оба решения пользователя о хранении.
    job.rememberPIN = usb;
    memset(job.buffer.mutableBytes, 0xa5, job.buffer.length);
    NSArray *files = @[[NSData dataWithBytes:"\1" length:1], [NSData dataWithBytes:"\2" length:1],
                       [NSData dataWithBytes:"\3" length:1]];
    NSError *issue = nil;
    id result = withFileDigests(4, 5, files, job, ^id(NSArray<NSData *> *digests, NSError **err) {
        assert(job.buffer.length == 0 && ![job cancel] && job.stage == SigningStageSigning);
        return signInOrder(digests, job, ^NSData *(NSData *digest) {
            assert(job.fileIndex == signs && digest.length == 32);
            assert(*(const unsigned char *)digest.bytes == ++signs);
            if (signs == 2 && mode == SignLost) return nil;
            return [digest subdataWithRange:NSMakeRange(0, 1)];
        }, err);
    }, &issue);
    [job erase]; // внешний finally Token.sign
    assert(!!result == (mode == Good) && !!issue == (mode != Good));
    if (mode == HashLost || mode == Cancel) assert(!logins && !signs && !logouts && hashes == 2);
    if (mode == LoginDenied) assert(logins == 1 && !signs && !logouts);
    if (mode == Good || mode == SignLost) {
        assert(logins == 1 && logouts == 1 && signs == (mode == Good ? 3 : 2));
    }
    BOOL entered = mode == Good || mode == SignLost;
    assert(job.loginSucceeded == entered && job.pinRejected == (mode == LoginDenied));
    assert((job.verifiedPIN != nil) == (entered && job.rememberPIN));
    if (job.verifiedPIN) {
        assert(job.verifiedPIN.length == 6 && *(const uint8_t *)job.verifiedPIN.bytes == 0xa5);
        wipePIN(job.verifiedPIN);
    }
    NSUInteger expected = mode == Good ? 3 : mode == SignLost ? 1 : 0;
    assert([job.detachedSignatures isEqualToArray:[files subarrayWithRange:NSMakeRange(0, expected)]]);
}

int main(void) {
    @autoreleasepool {
        for (unsigned i = Good; i <= SignLost; i++)
            for (int usb = 0; usb <= 1; ++usb)
                for (int fast = 0; fast <= 1; ++fast) test(i, usb, fast);
        puts("Пакет. Один вход для трёх подписей. Отмена, отказ PIN и обрыв без повтора. 20 сценариев.");
    }
    return 0;
}
