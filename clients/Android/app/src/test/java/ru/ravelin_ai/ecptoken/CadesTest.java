package ru.ravelin_ai.ecptoken;

import java.math.BigInteger;
import java.nio.file.*;
import java.util.Date;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.*;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.*;

/** Ключ живёт в JVM только в рамках теста. Проверяем CMS отдельно от нативной
 * подписи, тем же классом, которым приложение проверяет каждый результат. */
public class CadesTest {
    @Rule public TemporaryFolder tmp = new TemporaryFolder();
    private Path file, sig, out;
    private static KeyPair pair;
    private static X509CertificateHolder cert;

    static ContentSigner signer() throws Exception {
        return new JcaContentSignerBuilder("GOST3411-2012-256WITHECGOST3410-2012-256")
            .setProvider(Cades.BC).build(pair.getPrivate());
    }

    @BeforeClass public static void key() throws Exception {
        var g = KeyPairGenerator.getInstance("ECGOST3410-2012", Cades.BC);
        g.initialize(new ECGenParameterSpec("Tc26-Gost-3410-12-256-paramSetA"));
        pair = g.generateKeyPair();
        var name = new X500Name("CN=Test");
        cert = new JcaX509v3CertificateBuilder(name, BigInteger.ONE,
            new Date(System.currentTimeMillis()-60000), new Date(System.currentTimeMillis()+3600000),
            name, pair.getPublic()).build(signer());
    }

    @Before public void setup() throws Exception {
        Path dir = tmp.getRoot().toPath();
        file = dir.resolve("без расширения");
        sig = dir.resolve("тест.sig");
        out = dir.resolve("вложение");
    }

    private void sign(boolean attached, byte[] input) throws Exception {
        Files.write(file, input);
        var hash = MessageDigest.getInstance("GOST3411-2012-256", Cades.BC).digest(input);
        Cades.sign(file, sig, attached, cert, hash, signer());
    }

    @Test public void detached() throws Exception {
        sign(false, new byte[]{1,2,3});
        assertThrows(Cades.NeedOriginal.class, () -> Cades.verify(sig, null, out, null));
        assertFalse(Cades.verify(sig, file, out, cert).attached);
        assertFalse(Files.exists(out));
        Files.write(file, new byte[]{1,2,4});
        assertThrows(org.bouncycastle.cms.CMSSignerDigestMismatchException.class, () -> Cades.verify(sig, file, out, null));
    }
    @Test public void attached() throws Exception {
        byte[] binary = new byte[2*1024*1024+17];
        new java.util.Random(1).nextBytes(binary);
        sign(true, binary);
        assertTrue(Cades.verify(sig, file, out, cert).attached);
        assertArrayEquals(binary, Files.readAllBytes(out));
        Files.delete(out);
        byte[] tampered = Files.readAllBytes(sig);
        tampered[65536] ^= 1;
        Files.write(sig, tampered);
        assertThrows(org.bouncycastle.cms.CMSSignerDigestMismatchException.class, () -> Cades.verify(sig, null, out, null));
    }
    @Test public void emptyAttached() throws Exception {
        sign(true, new byte[0]);
        assertTrue(Cades.verify(sig, null, out, null).attached);
        assertEquals(0, Files.size(out));
    }
    @Test public void sameKeyDifferentCertificate() throws Exception {
        sign(false, new byte[]{1});
        var otherName = new X500Name("CN=Other");
        var other = new JcaX509v3CertificateBuilder(otherName, BigInteger.TEN, cert.getNotBefore(),
            cert.getNotAfter(), otherName, pair.getPublic()).build(signer());
        assertThrows(SignatureException.class, () -> Cades.verify(sig, file, out, other));
    }
}
