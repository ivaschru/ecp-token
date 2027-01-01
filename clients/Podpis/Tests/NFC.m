// Реальная точка вызова SCardControl из приложения, но без NFC и токена.
// Имена, типы и константы берём из заголовков установленной версии RtPcsc.
#import "../App/NFCSession.h"
#include <assert.h>
#include <string.h>

static unsigned calls;
static LONG response;

LONG SCardControl(SCARDHANDLE handle, DWORD code, LPCVOID bytes, DWORD count,
                  LPVOID out, DWORD capacity, LPDWORD returned) {
    ++calls;
    assert(handle == 7 && code == RUTOKEN_CONTROL_CODE_START_NFC);
    assert(!out && !capacity && !returned);

    // Проверяем только диапазон, который видит драйвер. Последний байт,
    // физически находящийся в C-строке за пределами count, не засчитывается.
    NSData *buffer = [NSData dataWithBytes:bytes length:count];
    NSString *text = [[NSString alloc] initWithData:buffer encoding:NSUTF8StringEncoding];
    NSArray<NSString *> *parts = [text componentsSeparatedByString:@"\0"];
    assert(parts.count == 4 && parts[0].length && parts[1].length);
    assert(!parts[2].length && !parts[3].length);
    return response;
}

int main(void) {
    @autoreleasepool {
        response = SCARD_S_SUCCESS;
        assert(startRutokenNFC(7) == SCARD_S_SUCCESS);
        response = SCARD_E_INVALID_PARAMETER;
        LONG status = startRutokenNFC(7);
        assert(status == response && calls == 2);
        assert([nfcStartError(status) containsString:@"0x80100004"]);
        assert([nfcStopError(RUTOKEN_NFC_STOP_REASON_TIMEOUT) containsString:@"истекло"]);
        assert([nfcStopError(RUTOKEN_NFC_STOP_REASON_CANCELLED_BY_USER) containsString:@"отменено"]);
        assert([nfcStopError(RUTOKEN_NFC_STOP_REASON_SYSTEM_REJECTED) containsString:@"iOS"]);
        puts("NFC. Формат обеих подсказок, длина, код сбоя, отмена и таймаут проверены.");
    }
}
