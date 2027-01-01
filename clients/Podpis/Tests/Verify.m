// Тест реального моста без токена. PDF и .sig читаются только локально.
// Не печатаем атрибуты владельца, содержимое файлов или серийные номера.
#import "../App/Token.m"
#import "../App/Verification.m"
#include <assert.h>

int main(int argc, char **argv) {
    @autoreleasepool {
        assert(matchesTransport(INTERFACE_TYPE_USB, YES));
        assert(!matchesTransport(INTERFACE_TYPE_USB, NO));
        assert(matchesTransport(INTERFACE_TYPE_NFC_TYPE_A, NO));
        assert(matchesTransport(INTERFACE_TYPE_NFC_TYPE_B, NO));
        assert(!matchesTransport(INTERFACE_TYPE_NFC_TYPE_A, YES));
        assert(!matchesTransport(0, YES) && !matchesTransport(0, NO));
        puts("USB и NFC разделены.");
        if (argc == 1) return 0;
        if (argc != 4) return 2;
        NSURL *trust = [NSURL fileURLWithPath:@(argv[3]) isDirectory:YES];
        NSURL *empty = [NSURL fileURLWithPath:[NSTemporaryDirectory()
            stringByAppendingPathComponent:NSUUID.UUID.UUIDString] isDirectory:YES];
        NSMutableData *pdf = [NSMutableData dataWithContentsOfFile:@(argv[1])];
        NSMutableData *sig = [NSMutableData dataWithContentsOfFile:@(argv[2])];
        assert(pdf.length && sig.length);
        NSError *error = nil;
        Verification *first = [Verification verifyPDF:pdf signature:sig expected:nil
                                               trust:trust cache:empty error:&error];
        if (!first) { puts(error.localizedDescription.UTF8String); return 3; }
        printf("ГОСТ и ESS верны, владелец=%d, время=%d, срок=%d, цепочка=%d, списки=%d, отзыв=%d\n",
            first.certificate.owner.length != 0, first.declaredTime != nil,
            first.certificate.current, first.chainValid, first.listsChecked, first.revoked);
        // Пропажа материалов доверия не превращает совпадение байтов в доверие.
        Verification *bare = [Verification verifyPDF:pdf signature:sig expected:first.certificate
                                              trust:empty cache:empty error:&error];
        assert(bare && !bare.chainValid && !bare.listsChecked);
        assert(![Verification verifyPDF:pdf signature:sig expected:[Certificate new]
                                 trust:trust cache:empty error:&error]);
        NSUInteger middle = pdf.length/2;
        ((uint8_t *)pdf.mutableBytes)[middle] ^= 1;
        assert(![Verification verifyPDF:pdf signature:sig expected:nil trust:trust cache:empty error:&error]);
        ((uint8_t *)pdf.mutableBytes)[middle] ^= 1;
        ((uint8_t *)sig.mutableBytes)[sig.length - 1] ^= 1;
        assert(![Verification verifyPDF:pdf signature:sig expected:nil trust:trust cache:empty error:&error]);
        assert(![Verification verifyPDF:pdf signature:pdf expected:nil trust:trust cache:empty error:&error]);
        assert(![Verification installList:sig issuer:@"fns" trust:trust cache:empty error:&error]);
        // Имитируем обновление списков при старой версии приложения, в
        // которой есть только доверенные сертификаты. Файлы удаляем целиком
        // вместе со своим уникальным каталогом, не затрагивая рабочий кэш.
        if (first.listsChecked) {
            NSURL *anchors = [empty URLByAppendingPathComponent:@"authorities"];
            NSURL *cache = [empty URLByAppendingPathComponent:@"lists"];
            NSFileManager *fm = NSFileManager.defaultManager;
            assert([fm createDirectoryAtURL:anchors withIntermediateDirectories:YES attributes:nil error:&error]);
            @try {
                for (NSString *name in @[@"fns.crt", @"root.crt"]) {
                    assert([fm copyItemAtURL:[trust URLByAppendingPathComponent:name]
                                       toURL:[anchors URLByAppendingPathComponent:name] error:&error]);
                }
                ((uint8_t *)sig.mutableBytes)[sig.length - 1] ^= 1;
                Verification *partial = [Verification verifyPDF:pdf signature:sig expected:nil
                                                         trust:anchors cache:cache error:&error];
                assert(partial.chainValid && !partial.listsChecked);
                for (NSString *name in @[@"root", @"fns"]) {
                    NSMutableData *crl = [NSMutableData dataWithContentsOfURL:listURL(trust, name)];
                    assert([Verification installList:crl issuer:name trust:anchors cache:cache error:&error]);
                    ((uint8_t *)crl.mutableBytes)[crl.length - 1] ^= 1;
                    assert(![Verification installList:crl issuer:name trust:anchors cache:cache error:&error]);
                }
                Verification *updated = [Verification verifyPDF:pdf signature:sig expected:nil
                                                         trust:anchors cache:cache error:&error];
                assert(updated.listsChecked && updated.revoked == first.revoked);
                puts("Проверены отсутствие списков, загрузка, отклонение подмены и сохранность кэша.");
            } @finally { [fm removeItemAtURL:empty error:NULL]; }
        }
        puts("Отклонены другой сертификат, изменённые PDF и SIG, подмена формата и ложный список.");
        return 0;
    }
}
