// Проверяем именно процедуру разовой диагностики. Вместо PKCS#11
// здесь счётчики вызовов. Ни один аппаратный токен не открывается.
#define TOKEN_BENCHMARK 1
#define C_GetMechanismInfo MeasureInfo
#define C_DigestInit MeasureStart
#define C_Digest MeasureOnce
#define C_DigestUpdate MeasureBlock
#define C_DigestFinal MeasureFinish
#define C_Login UnexpectedLogin
#define C_Sign UnexpectedSign
#import "../App/Token.m"
#include <assert.h>

static BOOL software, failSoftware;
static NSUInteger hardwareBlocks, hardwareWhole, phoneBlocks;
static CK_ULONG total;

CK_RV MeasureInfo(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info) {
    info->flags = CKF_HW | CKF_DIGEST;
    return CKR_OK;
}
CK_RV MeasureStart(CK_SESSION_HANDLE s, CK_MECHANISM_PTR mechanism) {
    software = mechanism->pParameter != NULL;
    total = 0;
    return software && failSoftware ? CKR_MECHANISM_PARAM_INVALID : CKR_OK;
}
CK_RV MeasureBlock(CK_SESSION_HANDLE s, CK_BYTE_PTR data, CK_ULONG length) {
    assert(length == (software ? 262144 : 4096));
    assert(data[0] == 0x5a && data[length-1] == 0x5a);
    if (software) phoneBlocks++; else hardwareBlocks++;
    total += length;
    return CKR_OK;
}
CK_RV MeasureFinish(CK_SESSION_HANDLE s, CK_BYTE_PTR output, CK_ULONG_PTR size) {
    assert(*size == 32);
    if (software) assert(total == 1048576 || total == 8388608);
    else assert(total == 8192 || total == 32768);
    memset(output, 0, *size);
    return CKR_OK;
}
CK_RV MeasureOnce(CK_SESSION_HANDLE s, CK_BYTE_PTR data, CK_ULONG count, CK_BYTE_PTR output, CK_ULONG_PTR size) {
    assert(!software && (count == 8192 || count == 32768));
    hardwareWhole++;
    memset(output, 0, *size);
    return CKR_OK;
}
CK_RV UnexpectedLogin(CK_SESSION_HANDLE s, CK_USER_TYPE type, CK_UTF8CHAR_PTR pin, CK_ULONG size) {
    abort();
}
CK_RV UnexpectedSign(CK_SESSION_HANDLE s, CK_BYTE_PTR data, CK_ULONG n, CK_BYTE_PTR out, CK_ULONG_PTR size) {
    abort();
}
int main(void) {
    @autoreleasepool {
        for (int usb = 0; usb <= 1; ++usb) {
            for (int failure = 0; failure <= 1; ++failure) {
                failSoftware = failure;
                hardwareBlocks = hardwareWhole = phoneBlocks = 0;
                NSArray<NSDictionary *> *rows = measureDigests(1, 1, usb);
                assert(rows.count == (failure ? 3 : 4));
                assert([rows.firstObject[@"ok"] boolValue] == !failure);
                assert([rows.lastObject[@"ok"] boolValue]);
                assert(phoneBlocks == (failure ? 0 : 36));
                assert(hardwareBlocks == (usb ? 10 : 0));
                assert(hardwareWhole == (usb ? 0 : 2));
                assert([NSJSONSerialization isValidJSONObject:rows]);
                for (NSDictionary *row in rows) {
                    assert(row.count == 5 && row[@"bytes"] && row[@"iphone"] && row[@"seconds"] && row[@"ok"] && row[@"error"]);
                }
            }
        }
        puts("Замер USB и NFC без PIN и подписи. Проверены объёмы, режимы, изоляция ошибок и поля отчёта.");
        return 0;
    }
}
