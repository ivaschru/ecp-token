package ru.ravelin_ai.ecptoken;

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.cms.*;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.ess.*;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.style.*;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.*;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import static org.bouncycastle.asn1.rosstandart.RosstandartObjectIdentifiers.*;

/** Формат одинаков для NFC и USB. Этот класс не имеет доступа к PIN и PKCS#11.
 * Выделенный экземпляр BC нужен и на Android с урезанным системным провайдером BC.
 * Не меняем порядок системных провайдеров для остальных библиотек приложения. */
final class Cades {
    static final Provider BC = new BouncyCastleProvider();
    static final AlgorithmIdentifier HASH = new AlgorithmIdentifier(id_tc26_gost_3411_12_256);
    static final AlgorithmIdentifier SIGN = new AlgorithmIdentifier(id_tc26_signwithdigest_gost_3410_12_256);
    static final ASN1ObjectIdentifier ESS = PKCSObjectIdentifiers.id_aa_signingCertificateV2;

    static boolean suitable(X509CertificateHolder cert) {
        KeyUsage usage = cert.getExtensions() == null ? null : KeyUsage.fromExtensions(cert.getExtensions());
        return id_tc26_gost_3410_12_256.equals(cert.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm())
            && (usage == null || usage.hasUsages(KeyUsage.digitalSignature) || usage.hasUsages(KeyUsage.nonRepudiation));
    }

    static String owner(X509CertificateHolder cert) {
        var names = cert.getSubject().getRDNs(BCStyle.CN);
        return names.length == 0 ? cert.getSubject().toString() :
            IETFUtils.valueToString(names[0].getFirst().getValue());
    }

    // Дайджест подписываемого снимка уже посчитан через rtpkcs11ecp до C_Login.
    // BC ещё раз читает снимок только для включения оригинала в присоединённый
    // контейнер. После C_Sign независимо проверяем и байты, и выбранный сертификат.
    static void sign(Path file, Path out, boolean attached, X509CertificateHolder cert,
                     byte[] hash, ContentSigner signer) throws Exception {
        DigestCalculatorProvider fixedDigest = algorithm -> {
            if (!algorithm.getAlgorithm().equals(HASH.getAlgorithm()))
                throw new OperatorCreationException("Нужен ГОСТ 2012/256");
            return new DigestCalculator() {
                public AlgorithmIdentifier getAlgorithmIdentifier() { return HASH; }
                public OutputStream getOutputStream() {
                    return new OutputStream() {
                        public void write(int ignored) {}
                        public void write(byte[] b, int off, int len) {}
                    };
                }
                public byte[] getDigest() { return hash.clone(); }
            };
        };
        // Отпечаток сертификата связывает ключ именно с выбранным сертификатом,
        // в том числе при перевыпуске на тот же ключ. У ESSCertIDv2 SHA-256 по умолчанию.
        var ref = new ESSCertIDv2(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
        var binding = new Attribute(ESS, new DERSet(new SigningCertificateV2(ref)));
        var builder = new SignerInfoGeneratorBuilder(fixedDigest)
            .setSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(new AttributeTable(binding)));
        var generator = new CMSSignedDataStreamGenerator();
        generator.addCertificate(cert);
        generator.addSignerInfoGenerator(builder.build(signer, cert));
        try (OutputStream raw = Files.newOutputStream(out, StandardOpenOption.CREATE_NEW);
             OutputStream content = generator.open(raw, attached)) {
            if (attached) Files.copy(file, content);
        }
    }

    static class NeedOriginal extends Exception {}
    static final class Result {
        final X509CertificateHolder cert;
        final boolean attached;
        Result(X509CertificateHolder c, boolean a) { cert = c; attached = a; }
    }

    // При входящей подписи не подставляем внешний файл вместо eContent.
    // В присоединённом формате проверяется только содержимое самого контейнера.
    // Оригинал для извлечения держим в закрытой временной папке до успешной проверки.
    static Result verify(Path signature, Path source, Path extracted, X509CertificateHolder expected)
            throws Exception {
        DigestCalculatorProvider digests = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();
        try (InputStream input = Files.newInputStream(signature)) {
            CMSSignedDataParser cms = new CMSSignedDataParser(digests, input);
            CMSTypedStream content = cms.getSignedContent();
            if (content != null) {
                try {
                    Files.copy(content.getContentStream(), extracted);
                    if (source != null && !MessageDigest.isEqual(sha256(source), sha256(extracted)))
                        throw new IOException("Вложенный файл отличается от оригинала.");
                    return check(cms, true, expected);
                } finally { cms.close(); }
            }
            cms.close();
        }
        if (source == null) throw new NeedOriginal();
        try (InputStream input = Files.newInputStream(signature);
             InputStream original = Files.newInputStream(source)) {
            var cms = new CMSSignedDataParser(digests, new CMSTypedStream(original), input);
            try {
                cms.getSignedContent().drain();
                return check(cms, false, expected);
            } finally { cms.close(); }
        }
    }

    @SuppressWarnings("unchecked")
    private static Result check(CMSSignedDataParser cms, boolean attached, X509CertificateHolder expected)
            throws Exception {
        require(CMSObjectIdentifiers.data.getId().equals(cms.getSignedContentTypeOID()));
        var certs = cms.getCertificates();
        var signers = cms.getSignerInfos().getSigners();
        require(signers.size() == 1);
        var signer = signers.iterator().next();
        require(HASH.getAlgorithm().getId().equals(signer.getDigestAlgOID()));
        Collection<X509CertificateHolder> found = certs.getMatches(signer.getSID());
        require(found.size() == 1);
        var cert = found.iterator().next();
        require(suitable(cert) && (expected == null || expected.equals(cert)));
        var attrs = signer.getSignedAttributes();
        require(attrs != null && attrs.getAll(ESS).size() == 1 && attrs.get(ESS).getAttrValues().size() == 1);
        ESSCertIDv2[] ids = SigningCertificateV2.getInstance(
            attrs.get(ESS).getAttrValues().getObjectAt(0)).getCerts();
        require(ids.length > 0);
        var ref = ids[0];
        String oid = ref.getHashAlgorithm().getAlgorithm().getId();
        require(oid.equals(HASH.getAlgorithm().getId()) || oid.equals("2.16.840.1.101.3.4.2.1"));
        require(MessageDigest.isEqual(MessageDigest.getInstance(oid, BC).digest(cert.getEncoded()), ref.getCertHash()));
        var issuer = ref.getIssuerSerial();
        if (issuer != null) {
            require(cert.getSerialNumber().equals(issuer.getSerial().getValue())
                && Arrays.asList(issuer.getIssuer().getNames()).contains(new GeneralName(cert.getIssuer())));
        }
        require(signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(cert)));
        return new Result(cert, attached);
    }

    private static void require(boolean valid) throws SignatureException {
        if (!valid) throw new SignatureException("Подпись не подтверждена.");
    }

    static byte[] sha256(Path file) throws Exception {
        var md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(file)) {
            byte[] buf = new byte[65536];
            for (int n; (n = in.read(buf)) >= 0;) md.update(buf, 0, n);
        }
        return md.digest();
    }
}
