using System.Security.Cryptography;
using Windows.Security.Credentials;
using Windows.Security.Cryptography;
using Windows.Security.Cryptography.Core;

namespace EcpToken;

// Выделенный ключ Windows Hello нужен только для открытия местной записи.
// Только RequestSignAsync запрашивает подтверждение и даёт её ключевой
// материал. Ни OpenAsync, ни наличие файла, ни флаг в настройках не дают PIN.
internal sealed class WindowsHello : IHelloKey
{
    internal static async Task<bool> Available()
    {
        // На части установок API находится в SDK, но недоступен текущему
        // приложению или учётной записи. Ручной вход работает в обоих случаях.
        try { return await KeyCredentialManager.IsSupportedAsync(); }
        catch { return false; }
    }

    public async Task<byte[]> Answer(string name,byte[] challenge,bool create)
    {
        var result = create
            ? await KeyCredentialManager.RequestCreateAsync(name,KeyCredentialCreationOption.FailIfExists)
            : await KeyCredentialManager.OpenAsync(name);
        if (result.Status != KeyCredentialStatus.Success)
            throw new InvalidOperationException("Ключ Windows Hello недоступен.");

        byte[] answer = [];
        try
        {
            // Каждый пакет требует своего вызова Hello из формы подтверждения.
            // Не кэшируем ответ, ключ AES или открытый PIN между операциями.
            var key = result.Credential;
            var proof = await key.RequestSignAsync(CryptographicBuffer.CreateFromByteArray(challenge));
            if (proof.Status != KeyCredentialStatus.Success)
                throw new OperationCanceledException("Windows Hello не подтвердил доступ.");
            CryptographicBuffer.CopyToByteArray(proof.Result,out answer);

            // Microsoft документирует RSA/SHA-256 + подпись PKCS#1 v1.5.
            // В частности, PSS дал бы разные байты для одного сообщения и
            // запись уже нельзя было бы открыть. Проверяем конкретный ответ
            // штатным .NET до сохранения, не пытаясь менять алгоритм.
            var encoded = key.RetrievePublicKey(CryptographicPublicKeyBlobType.X509SubjectPublicKeyInfo);
            CryptographicBuffer.CopyToByteArray(encoded,out var publicKey);
            using var verifier = RSA.Create();
            verifier.ImportSubjectPublicKeyInfo(publicKey,out _);
            if (!verifier.VerifyData(challenge,answer,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1))
                throw new CryptographicException("Этот способ подтверждения Windows Hello не поддерживается.");
            return answer;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(answer);
            // При отмене регистрации удаляем созданный для неё
            // ключ. Отмена обычной подписи не сбрасывает сохранённый PIN.
            if (create) await Delete(name);
            throw;
        }
    }

    public async Task Delete(string name) => await KeyCredentialManager.DeleteAsync(name);
}
