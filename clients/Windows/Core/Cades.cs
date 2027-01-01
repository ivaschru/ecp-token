using System.IO;
using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Ess;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using Time = Org.BouncyCastle.Asn1.Cms.Time;

namespace EcpToken;

internal sealed record Verified(X509Certificate Certificate, byte[]? Embedded, DateTime? Signed);

// ГОСТ 2012/256, один подписант. Криптографические примитивы выполняют
// rtPKCS11ECP и Bouncy Castle. Здесь определяем профиль контейнера и ESS.
internal static class Cades
{
    internal static readonly DerObjectIdentifier Key = new("1.2.643.7.1.1.1.1");
    private static readonly DerObjectIdentifier Combined = new("1.2.643.7.1.1.3.2");
    internal static readonly DerObjectIdentifier Hash = new("1.2.643.7.1.1.2.2");
    private static readonly DerObjectIdentifier Ess = new("1.2.840.113549.1.9.16.2.47");
    private static readonly AlgorithmIdentifier Algorithm = new(Hash);

    internal static bool Supports(X509Certificate cert)
    {
        bool[]? usage = cert.GetKeyUsage();
        return Key.Equals(cert.SubjectPublicKeyInfo.Algorithm.Algorithm)
            && (usage == null || usage[0] || usage[1]);
    }

    internal static string Owner(X509Certificate cert) =>
        cert.SubjectDN.GetValueList(X509Name.CN).FirstOrDefault() ??
        cert.SubjectDN.GetValueList(X509Name.O).FirstOrDefault() ?? "Без названия";

    // Подпись строится по DER-кодировке подписываемых атрибутов. Хеш исходника
    // уже получен в выбранном режиме. Сертификат включается в ESS целиком через
    // его хеш плюс идентификатор издателя и серийный номер (RFC 5035).
    internal static byte[] Create(X509Certificate cert, byte[] content, byte[] digest,
                                  bool attached, Func<byte[],byte[]> signAttributes)
    {
        var serial = new IssuerSerial(cert.IssuerDN, new DerInteger(cert.SerialNumber));
        var reference = new EssCertIDv2(Algorithm, DigestUtilities.CalculateDigest(Hash, cert.GetEncoded()), serial);
        var attributes = new DerSet(
            new Attribute(CmsAttributes.ContentType, new DerSet(CmsObjectIdentifiers.Data)),
            new Attribute(CmsAttributes.SigningTime, new DerSet(new Time(DateTime.UtcNow))),
            new Attribute(CmsAttributes.MessageDigest, new DerSet(new DerOctetString(digest))),
            new Attribute(Ess, new DerSet(new SigningCertificateV2(reference))));
        var signature = signAttributes(attributes.GetDerEncoded());
        var id = new SignerIdentifier(new IssuerAndSerialNumber(cert.IssuerDN, cert.SerialNumber));
        var signer = new SignerInfo(id, Algorithm, attributes, new AlgorithmIdentifier(Key),
                                     new DerOctetString(signature), null);
        var body = new ContentInfo(CmsObjectIdentifiers.Data, attached ? new DerOctetString(content) : null);
        var signed = new SignedData(new DerSet(Algorithm), body, new DerSet(cert.CertificateStructure),
                                  null, new DerSet(signer));
        return new ContentInfo(CmsObjectIdentifiers.SignedData, signed).GetDerEncoded();
    }

    // Не превращаем документ из внешней пары в «проверенный» при наличии
    // вложения в самой подписи. Если переданы оба, требуем побайтное совпадение.
    internal static Verified Verify(byte[] signature, byte[]? original, X509Certificate? expected = null)
    {
        var root = ContentInfo.GetInstance(Asn1Object.FromByteArray(signature));
        if (!CmsObjectIdentifiers.SignedData.Equals(root.ContentType))
            throw new InvalidDataException("Выберите подпись CMS (.sig).");
        var data = SignedData.GetInstance(root.Content);
        if (!CmsObjectIdentifiers.Data.Equals(data.EncapContentInfo.ContentType))
            throw new InvalidDataException("В контейнере неподдерживаемый тип данных.");
        byte[]? embedded = Asn1OctetString.GetInstance(data.EncapContentInfo.Content)?.GetOctets();
        if (original == null && embedded == null) throw new NeedsOriginal();
        if (original != null && embedded != null && !original.AsSpan().SequenceEqual(embedded))
            throw new InvalidDataException("Выбранный файл отличается от вложения.");
        var cms = embedded == null
            ? new CmsSignedData(new CmsProcessableByteArray(original!), root)
            : new CmsSignedData(root);
        var signers = cms.GetSignerInfos().GetSigners();
        if (signers.Count != 1)
            throw new InvalidDataException("Поддерживаются подписи одного владельца.");
        var signer = signers[0];
        if (!Hash.Equals(signer.DigestAlgorithmID.Algorithm) ||
            !(Key.Equals(signer.SignatureAlgorithm.Algorithm) || Combined.Equals(signer.SignatureAlgorithm.Algorithm)))
            throw new InvalidDataException("Поддерживается ГОСТ Р 34.10-2012 на 256 бит.");
        var matching = cms.GetCertificates().EnumerateMatches(signer.SignerID).ToArray();
        if (matching.Length != 1 || !Supports(matching[0]) ||
            (expected != null && !expected.Equals(matching[0])))
            throw new InvalidDataException("Не найден однозначно соответствующий подписи сертификат.");
        var cert = matching[0];
        // Verify(publicKey) проверяет CMS, содержание и подписанные атрибуты.
        // Срок действия отображается отдельно. Не делаем вывод о доверии к УЦ.
        if (!signer.Verify(cert.GetPublicKey()))
            throw new InvalidDataException("Подпись не соответствует документу.");
        CheckBinding(signer, cert);
        var stamp = signer.SignedAttributes[CmsAttributes.SigningTime];
        DateTime? signed = stamp == null ? null : Time.GetInstance(stamp.AttrValues[0]).ToDateTime();
        return new Verified(cert, embedded, signed);
    }

    internal static void CheckBinding(SignerInformation signer, X509Certificate cert)
    {
        var attrs = signer.SignedAttributes;
        if (attrs == null || attrs.GetAll(Ess).Count != 1 || attrs[Ess].AttrValues.Count != 1)
            throw new InvalidDataException("Отсутствует однозначная привязка CAdES к сертификату.");
        var refs = SigningCertificateV2.GetInstance(attrs[Ess].AttrValues[0]).GetCerts();
        if (refs.Length == 0) throw new InvalidDataException("Пустая ссылка на сертификат.");
        var first = refs[0];
        var hash = first.HashAlgorithm.Algorithm;
        if (!Hash.Equals(hash) && hash.Id != "2.16.840.1.101.3.4.2.1")
            throw new InvalidDataException("Неподдерживаемый алгоритм хеша сертификата.");
        var issuer = first.IssuerSerial;
        if (!CryptographicOperations.FixedTimeEquals(first.GetCertHash(),
                DigestUtilities.CalculateDigest(hash, cert.GetEncoded())) ||
            (issuer != null && (!issuer.Serial.Value.Equals(cert.SerialNumber) ||
                !issuer.Issuer.GetNames().Contains(new GeneralName(cert.IssuerDN)))))
            throw new InvalidDataException("Подпись не привязана к этому сертификату.");
    }
}

internal sealed class NeedsOriginal() : Exception("Для отсоединённой подписи нужен исходный файл.");
