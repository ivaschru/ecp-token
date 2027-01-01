#pragma once
#import <Foundation/Foundation.h>
#include <RtPcsc/winscard.h>

static inline LONG startRutokenNFC(SCARDHANDLE handle) {
    // RtPcsc принимает две подсказки UTF-8 и пустой элемент в конце.
    // Длина определяется после локализации. Каждая строка включает свой
    // нулевой байт, за последней строкой идёт второй нулевой байт.
    // https://dev.rutoken.ru/pages/viewpage.action?pageId=81527019
    NSMutableData *prompt = [NSMutableData data];
    for (NSString *line in @[NSLocalizedString(@"Приложите Рутокен к верхней части iPhone.", nil), NSLocalizedString(@"Держите токен неподвижно.", nil), @""]) {
        [prompt appendBytes:line.UTF8String length:[line lengthOfBytesUsingEncoding:NSUTF8StringEncoding] + 1];
    }
    return SCardControl(handle, RUTOKEN_CONTROL_CODE_START_NFC, prompt.bytes, (DWORD)prompt.length,
                        NULL, 0, NULL);
}

// Отказ запуска происходит до появления карты. Причина завершения предыдущего
// сеанса могла сохраниться в драйвере, поэтому здесь используем только LONG
// текущего вызова. Код не содержит данных документа, сертификата или PIN.
static inline NSString *nfcStartError(LONG status) {
    NSString *message;
    switch (status) {
        case SCARD_E_INVALID_PARAMETER:
        case SCARD_E_INVALID_VALUE:
            message = NSLocalizedString(@"Библиотека Рутокена отклонила параметры запуска NFC.", nil);
            break;
        case SCARD_E_SHARING_VIOLATION:
            message = NSLocalizedString(@"Считыватель NFC занят. Завершите другое сканирование и повторите попытку.", nil);
            break;
        case SCARD_E_READER_UNAVAILABLE:
            message = NSLocalizedString(@"Считыватель NFC сейчас недоступен.", nil);
            break;
        default:
            message = NSLocalizedString(@"Не удалось запустить сканирование NFC.", nil);
    }
    return [NSString stringWithFormat:@"%@\nRtPcsc START_NFC · 0x%08X", message, (unsigned int)status];
}

static inline NSString *nfcStopError(uint8_t reason) {
    switch (reason) {
        case RUTOKEN_NFC_STOP_REASON_CANCELLED_BY_USER: return NSLocalizedString(@"Сканирование отменено.", nil);
        case RUTOKEN_NFC_STOP_REASON_TIMEOUT: return NSLocalizedString(@"Время NFC-сеанса истекло. Попробуйте ещё раз.", nil);
        case RUTOKEN_NFC_STOP_REASON_SYSTEM_REJECTED: return NSLocalizedString(@"iOS отклонила NFC-сеанс. Закройте другое сканирование и повторите попытку.", nil);
        case RUTOKEN_NFC_STOP_REASON_UNSUPPORTED_DEVICE: return NSLocalizedString(@"На этом устройстве недоступно чтение Рутокена через NFC.", nil);
        case RUTOKEN_NFC_STOP_REASON_CONNECTION_LOST: return NSLocalizedString(@"Связь прервалась. Удерживайте Рутокен у верхнего края iPhone.", nil);
        default: return [NSString stringWithFormat:NSLocalizedString(@"Сканирование завершилось без чтения карты. Код RtPcsc %u.", nil), (unsigned)reason];
    }
}
