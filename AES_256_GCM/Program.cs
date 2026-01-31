using System.Security.Cryptography;
using System.Text;

namespace AES_256_GCM
{
    internal class Program
    {
        // Длина ключа AES-256 (в байтах)
        private const int KeySize = 32; // 256 бит = 32 байта
        // Длина соли для PBKDF2 (в байтах)
        private const int SaltSize = 8; // 8 байт = 64 бита
        // Размер тега аутентификации для GCM (в байтах)
        private const int TagSize = 16; // 16 байт = 128 бит
        // Размер IV для AES-GCM (в байтах)
        private const int IvSize = 96 / 8; // 96 бит = 12 байт
        // Количество итераций для PBKDF2
        private const int Pbkdf2Iterations = 100000;

        static void Main()
        {
            Console.WriteLine("=== AES-256-GCM Шифрование/Расшифровка ===");

            while (true)
            {
                Console.Write("\nВведите строку для шифровки или 'exit' для выхода: ");
                string? input = Console.ReadLine();
                if (input?.ToLower() == "exit")
                {
                    break;
                }
                if (string.IsNullOrEmpty(input))
                {
                    Console.WriteLine("Строка не может быть пустой.");
                    continue;
                }
                // Запрашиваем пароль у пользователя
                Console.Write("Введите пароль: ");
                string password = ReadPassword();
                Console.WriteLine(); // Для новой строки после ввода пароля
                try
                {
                    // Шифруем строку
                    byte[] encryptedData = EncryptAesGcm(Encoding.UTF8.GetBytes(input), password);
                    Console.WriteLine($"Зашифрованные данные (в Base64): {Convert.ToBase64String(encryptedData)}");
                    // Расшифровываем строку
                    byte[] decryptedData = DecryptAesGcm(encryptedData, password);
                    string decryptedText = Encoding.UTF8.GetString(decryptedData);
                    Console.WriteLine($"Расшифрованная строка: {decryptedText}");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Ошибка: {ex.Message}");
                }
            }
        }
        public static byte[] EncryptAesGcm(byte[] data, string password)
        {
            // Генерируем случайную соль для PBKDF2
            byte[] salt = new byte[SaltSize];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(salt);
            }
            // Генерируем ключ с помощью PBKDF2
            byte[] key = Pbkdf2(password, salt);
            // Генерируем случайный IV для AES-GCM
            byte[] iv = new byte[IvSize];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(iv);
            }
            // Подготовим массивы для тега аутентификации и зашифрованных данных
            byte[] tag = new byte[TagSize];
            byte[] ciphertext = new byte[data.Length];
            // Выполняем шифрование AES-GCM
            using (AesGcm aesGcm = new(key, TagSize))
            {
                aesGcm.Encrypt(iv, data, ciphertext, tag);
            }
            // Формируем итоговый массив в формате [Salt][IV][Tag][Ciphertext]
            using var output = new MemoryStream();
            output.Write(salt, 0, SaltSize);
            output.Write(iv, 0, IvSize);
            output.Write(tag, 0, TagSize);
            output.Write(ciphertext, 0, ciphertext.Length);
            return output.ToArray();
        }
        public static byte[] DecryptAesGcm(byte[] encryptedData, string password)
        {
            // Проверяем минимальную длину данных
            if (encryptedData.Length < SaltSize + IvSize + TagSize)
            {
                throw new ArgumentException("Недостаточная длина зашифрованных данных.");
            }
            // Извлекаем компоненты из зашифрованных данных
            byte[] salt = new byte[SaltSize];
            Array.Copy(encryptedData, 0, salt, 0, SaltSize);

            byte[] iv = new byte[IvSize];
            Array.Copy(encryptedData, SaltSize, iv, 0, IvSize);

            byte[] tag = new byte[TagSize];
            Array.Copy(encryptedData, SaltSize + IvSize, tag, 0, TagSize);

            int ciphertextLength = encryptedData.Length - SaltSize - IvSize - TagSize;
            byte[] ciphertext = new byte[ciphertextLength];
            Array.Copy(encryptedData, SaltSize + IvSize + TagSize, ciphertext, 0, ciphertextLength);

            // Восстанавливаем ключ с помощью PBKDF2
            byte[] key = Pbkdf2(password, salt);

            // Подготовим массив для расшифрованных данных
            byte[] plaintext = new byte[ciphertext.Length];

            // Выполняем расшифровку AES-GCM
            using (AesGcm aesGcm = new(key, TagSize))
            {
                aesGcm.Decrypt(iv, ciphertext, tag, plaintext);
            }
            return plaintext;
        }
        private static byte[] Pbkdf2(string password, byte[] salt)
        {
            var key = Rfc2898DeriveBytes.Pbkdf2(password, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, KeySize);
            return key; // 32 байта для AES-256
        }
        private static string ReadPassword()
        {
            StringBuilder password = new();
            ConsoleKeyInfo key;
            do
            {
                key = Console.ReadKey(true);
                if (key.Key != ConsoleKey.Backspace && key.Key != ConsoleKey.Enter)
                {
                    password.Append(key.KeyChar);
                    Console.Write("*");
                }
                else if (key.Key == ConsoleKey.Backspace && password.Length > 0)
                {
                    password.Remove(password.Length - 1, 1);
                    Console.Write("\b \b");
                }
            }
            while (key.Key != ConsoleKey.Enter);
            return password.ToString();
        }
    }
}