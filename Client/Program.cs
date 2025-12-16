using System;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

class Client
{
    static TcpClient client;
    static NetworkStream stream;

    static RSACryptoServiceProvider rsa;
    static byte[] myPublicKey;
    static byte[] remotePublicKey;

    static byte[] aesKey;   // 32 bytes
    static byte[] hmacKey;  // 32 bytes

    static bool isInitiator;

    static void Main()
    {
        Console.Write("Is initiator (A)? (y/n): ");
        isInitiator = Console.ReadLine().ToLower() == "y";
        Console.Clear();
        client = new TcpClient("127.0.0.1", 9000);
        stream = client.GetStream();

        // Receive CONNECTED
        byte[] buf = new byte[128];
        int len = stream.Read(buf, 0, buf.Length);
        if (Encoding.UTF8.GetString(buf, 0, len) == "CONNECTED")
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("[INFO] Connected successfully");
            Console.ResetColor();
        }

        rsa = new RSACryptoServiceProvider(2048);
        myPublicKey = rsa.ExportCspBlob(false);

        SendPacket("PUBKEY", myPublicKey);

        new Thread(ReceiveLoop).Start();

        while (true)
        {
            if (aesKey == null)
            {
                Thread.Sleep(200);
                continue;
            }

            string msg = Console.ReadLine();
            if (!string.IsNullOrEmpty(msg))
                SendEncryptedMessage(msg);
        }
    }
    static void ReceiveLoop()
    {
        while (true)
        {
            Packet p = ReceivePacket();

            if (p.Type == "PUBKEY")
            {
                remotePublicKey = p.Data;
                Console.WriteLine("[INFO] Received public key");

                if (isInitiator && aesKey == null)
                    SendAesKey();
            }
            else if (p.Type == "AESKEY")
            {
                byte[] keyMaterial = rsa.Decrypt(p.Data, true);
                aesKey = new byte[32];
                hmacKey = new byte[32];

                Buffer.BlockCopy(keyMaterial, 0, aesKey, 0, 32);
                Buffer.BlockCopy(keyMaterial, 32, hmacKey, 0, 32);

                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("[INFO] AES key established");
                Console.ResetColor();
            }
            else if (p.Type == "MSG")
            {
                DecryptAndDisplay(p.Data);
            }
        }
    }
    static void SendAesKey()
    {
        aesKey = RandomBytes(32);
        hmacKey = RandomBytes(32);

        byte[] keyMaterial = Combine(aesKey, hmacKey);

        var rsaRemote = new RSACryptoServiceProvider();
        rsaRemote.ImportCspBlob(remotePublicKey);

        byte[] encrypted = rsaRemote.Encrypt(keyMaterial, true);
        SendPacket("AESKEY", encrypted);

        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine("[INFO] AES key sent");
        Console.ResetColor();
    }
    static void SendEncryptedMessage(string text)
    {
        byte[] iv = RandomBytes(16);
        byte[] plaintext = Encoding.UTF8.GetBytes(text);

        byte[] cipher;
        using (var aes = new AesCryptoServiceProvider())
        {
            aes.Key = aesKey;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using (var enc = aes.CreateEncryptor())
                cipher = enc.TransformFinalBlock(plaintext, 0, plaintext.Length);
        }

        byte[] mac;
        using (var hmac = new HMACSHA256(hmacKey))
            mac = hmac.ComputeHash(Combine(iv, cipher));

        byte[] payload = Combine(iv, cipher, mac);
        SendPacket("MSG", payload);

        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine("[CIPHER] " + Convert.ToBase64String(payload));
        Console.ResetColor();
    }

    static void DecryptAndDisplay(byte[] payload)
    {
        byte[] iv = new byte[16];
        byte[] mac = new byte[32];
        byte[] cipher = new byte[payload.Length - 48];

        Buffer.BlockCopy(payload, 0, iv, 0, 16);
        Buffer.BlockCopy(payload, payload.Length - 32, mac, 0, 32);
        Buffer.BlockCopy(payload, 16, cipher, 0, cipher.Length);

        using (var hmac = new HMACSHA256(hmacKey))
        {
            byte[] check = hmac.ComputeHash(Combine(iv, cipher));
            if (!Compare(mac, check))
                throw new CryptographicException("HMAC invalid");
        }

        byte[] plain;
        using (var aes = new AesCryptoServiceProvider())
        {
            aes.Key = aesKey;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using (var dec = aes.CreateDecryptor())
                plain = dec.TransformFinalBlock(cipher, 0, cipher.Length);
        }

        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine("[CIPHER] " + Convert.ToBase64String(payload));

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("[PLAIN ] " + Encoding.UTF8.GetString(plain));
        Console.ResetColor();
    }
    class Packet { public string Type; public byte[] Data; }

    static void SendPacket(string type, byte[] data)
    {
        byte[] t = Encoding.UTF8.GetBytes(type);
        stream.Write(BitConverter.GetBytes(t.Length), 0, 4);
        stream.Write(t, 0, t.Length);
        stream.Write(BitConverter.GetBytes(data.Length), 0, 4);
        stream.Write(data, 0, data.Length);
    }

    static Packet ReceivePacket()
    {
        int tLen = BitConverter.ToInt32(ReadExact(4), 0);
        string type = Encoding.UTF8.GetString(ReadExact(tLen));
        int dLen = BitConverter.ToInt32(ReadExact(4), 0);
        return new Packet { Type = type, Data = ReadExact(dLen) };
    }

    static byte[] ReadExact(int len)
    {
        byte[] b = new byte[len];
        int r = 0;
        while (r < len) r += stream.Read(b, r, len - r);
        return b;
    }
    static byte[] RandomBytes(int len)
    {
        byte[] b = new byte[len];
        using (var rng = new RNGCryptoServiceProvider())
            rng.GetBytes(b);
        return b;
    }

    static byte[] Combine(params byte[][] arrays)
    {
        using (var ms = new MemoryStream())
        {
            foreach (var a in arrays) ms.Write(a, 0, a.Length);
            return ms.ToArray();
        }
    }

    static bool Compare(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) return false;
        int r = 0;
        for (int i = 0; i < a.Length; i++) r |= a[i] ^ b[i];
        return r == 0;
    }
}
