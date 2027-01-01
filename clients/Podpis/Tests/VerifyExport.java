import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.Security;
import java.security.cert.*;
import java.util.*;

import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Независимый локальный тест результата «Подписи». Не использует SDK Рутокена,
 * закрытый ключ или доверенные сертификаты из приложения. Один подписант ГОСТ
 * 2012/256. Для обеих форм сверяем результат с исходным файлом.
 * Проверка соответствия требованиям УКЭП выходит за рамки теста.
 */
public final class VerifyExport {
    // УЦ Минцифры 2022. SHA-256 исходного DER, сверенного по отпечатку
    // из ссылки ФНС. Не доверяем корню, полученному внутри самой подписи.
    private static final String ROOT_SHA256 =
        "4bb37cc7c0ff4bf2aa893e95076ebb3565c69237ee1b61635beee4c1966495c7";

    private static void require(boolean ok, String reason) {
        if (!ok) throw new IllegalArgumentException(reason);
    }

    private static <T> T only(Collection<T> values, String name) {
        require(values.size() == 1, "Ожидался один объект – " + name);
        return values.iterator().next();
    }

    private static SignerInformation signer(byte[] pdf, byte[] signature) throws Exception {
        var cms = new CMSSignedData(new CMSProcessableByteArray(pdf), signature);
        return only(cms.getSignerInfos().getSigners(), "подписант");
    }

    private static void checkBinding(SignerInformation signer, X509CertificateHolder cert)
            throws Exception {
        // Проверка CMS связывает документ и ключ. Атрибут ESS отдельно связывает
        // подпись с конкретным сертификатом, даже если тот же ключ переиздавался.
        var attrs = signer.getSignedAttributes();
        var oid = PKCSObjectIdentifiers.id_aa_signingCertificateV2;
        require(attrs != null && attrs.getAll(oid).size() == 1
            && attrs.get(oid).getAttrValues().size() == 1, "Нужен один signingCertificateV2");
        var ids = SigningCertificateV2.getInstance(
            attrs.get(oid).getAttrValues().getObjectAt(0)).getCerts();
        require(ids.length > 0, "В signingCertificateV2 нет ссылки на сертификат");
        var ref = ids[0];
        var hash = MessageDigest.getInstance(ref.getHashAlgorithm().getAlgorithm().getId(), "BC");
        require(MessageDigest.isEqual(hash.digest(cert.getEncoded()), ref.getCertHash()),
            "Не совпал хеш сертификата");
        var serial = ref.getIssuerSerial();
        if (serial != null) {
            require(cert.getSerialNumber().equals(serial.getSerial().getValue())
                && Arrays.asList(serial.getIssuer().getNames()).contains(new GeneralName(cert.getIssuer())),
                "Не совпал издатель или номер сертификата");
        }
    }

    private static void checkPath(X509CertificateHolder holder, String[] args) throws Exception {
        var cf = CertificateFactory.getInstance("X.509", "BC");
        var root = new X509CertificateHolder(Files.readAllBytes(Path.of(args[3])));
        var sha = MessageDigest.getInstance("SHA-256").digest(root.getEncoded());
        require(ROOT_SHA256.equals(HexFormat.of().formatHex(sha)), "Неизвестный корень");
        var converter = new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().setProvider("BC");
        var anchor = converter.getCertificate(root);
        var now = new Date();
        anchor.checkValidity(now);
        anchor.verify(anchor.getPublicKey(), "BC");
        var params = new PKIXParameters(Set.of(new TrustAnchor(anchor, null)));
        params.setDate(now);
        // Только предоставленные полные списки. Отключение сетевого поиска
        // не отключает проверку отзыва. Пропуск списка не считается успехом.
        try (var issuer = Files.newInputStream(Path.of(args[2]));
             var leafList = Files.newInputStream(Path.of(args[4]));
             var caList = Files.newInputStream(Path.of(args[5]))) {
            var path = cf.generateCertPath(List.of(converter.getCertificate(holder),
                cf.generateCertificate(issuer)));
            var crls = List.of(cf.generateCRL(leafList), cf.generateCRL(caList));
            for (var item : crls) {
                var crl = (X509CRL) item;
                require(!crl.getThisUpdate().after(now) && crl.getNextUpdate() != null
                    && crl.getNextUpdate().after(now), "Список отзыва вне срока действия");
            }
            params.addCertStore(CertStore.getInstance("Collection",
                new CollectionCertStoreParameters(crls), "BC"));
            params.setRevocationEnabled(true);
            CertPathValidator.getInstance("PKIX", "BC").validate(path, params);
        }
        System.out.println("Цепочка и списки отзыва проверены на " + now.toInstant());
    }

    public static void main(String[] args) throws Exception {
        require(args.length == 2 || args.length == 6,
            "FILE SIG [FNS.crt guc2022.crt FNS.crl guc2022.crl]");
        System.setProperty("org.bouncycastle.x509.enableCRLDP", "false");
        Security.addProvider(new BouncyCastleProvider());
        byte[] pdf = Files.readAllBytes(Path.of(args[0]));
        byte[] sig = Files.readAllBytes(Path.of(args[1]));
        var container = new CMSSignedData(sig);
        // Во время независимого теста экспорта всегда есть исходный файл.
        // При наличии eContent проверяем подпись по данным самого контейнера.
        // Дополнительно сравниваем их с оригиналом из аргументов теста.
        boolean detached = container.isDetachedSignature();
        if (!detached) {
            require(container.getSignedContent().getContent() instanceof byte[] data
                && Arrays.equals(pdf, data), "Вложение отличается от оригинала");
        }
        var si = detached ? signer(pdf, sig) :
            only(container.getSignerInfos().getSigners(), "подписант");
        System.out.println(detached ? "Отсоединённая подпись" : "Присоединённая подпись");
        require("1.2.643.7.1.1.2.2".equals(si.getDigestAlgOID())
            && "1.2.643.7.1.1.1.1".equals(si.getEncryptionAlgOID()),
            "Алгоритмы отличаются от экспорта прототипа ГОСТ 2012/256");
        // Выбираем по идентификатору подписанта, а не по порядку в наборе.
        var matches = container.getCertificates().getMatches(null).stream()
            .filter(c -> si.getSID().match(c)).toList();
        var cert = only(matches, "сертификат подписанта");
        var verifier = new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(cert);
        require(si.verify(verifier), "Подпись неверна");
        checkBinding(si, cert);
        System.out.println("ГОСТ, исходные байты и привязка сертификата проверены");
        var time = si.getSignedAttributes().get(CMSAttributes.signingTime);
        if (time != null) {
            var instant = Time.getInstance(time.getAttrValues().getObjectAt(0)).getDate().toInstant();
            System.out.println("Время со слов подписанта (UTC) – " + instant);
        }

        // Новый объект CMS исключает повторное использование хеша оригинала.
        // Отказ засчитываем только при несовпадении хеша, не при сбое библиотеки.
        byte[] changed = Arrays.copyOf(pdf, pdf.length + 1);
        changed[pdf.length] = 0x20;
        try {
            signer(changed, sig).verify(verifier);
            throw new IllegalStateException("Добавление пробела не вызвало ошибку хеша");
        } catch (CMSSignerDigestMismatchException expected) {
            System.out.println("Копия с добавленным байтом отклонена");
        }
        if (args.length == 6) checkPath(cert, args);
        else System.out.println("Цепочка и отзыв не проверялись");
    }
}
