using System;
using System.IO;
using System.Windows.Forms;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Threading;
using System.IO.Pipes;
using System.Security.Cryptography;
class Check
{
    static byte[] Key(out string pin)
    {
        using (var ec = new ECDiffieHellmanCng(256))
        {
            pin = Convert.ToBase64String(Wire.Hash(ec.PublicKey.ToByteArray()));
            return ec.Key.Export(CngKeyBlobFormat.EccPrivateBlob);
        }
    }
    [STAThread]
    static void Main()
    {
        try
        {
            TestPairing();
            Test();
        }
        catch (Exception e)
        {
            Console.WriteLine(e);
            Environment.Exit(1);
        }
    }
    static void TestPairing()
    {
        var temp = Path.Combine(Path.GetTempPath(), "TwinBridge-Test-" + Guid.NewGuid().ToString("N"));
        var left = Path.Combine(temp, "A");
        var right = Path.Combine(temp, "B");
        var a = Path.Combine(left, "pending.bin");
        var b = Path.Combine(right, "pending.bin");
        try
        {
            using (var wizard = new Pairing(left)) { }
            using (var wizard = new Pairing(right)) { }
            string fpA = Pairing.Fingerprint(a), fpB = Pairing.Fingerprint(b);
            try
            {
                Pairing.Save(left, a, true, "192.0.2.1", fpA, false);
                throw new Exception("Should reject self-pairing");
            }
            catch (InvalidDataException) { }
            Pairing.Save(left, a, true, "192.0.2.1", fpB, false);
            Pairing.Save(right, b, false, "", fpA, true);
            if (Pairing.Fingerprint(Path.Combine(left, "Left", "device.bin")) != fpA ||
                Pairing.Fingerprint(Path.Combine(right, "Right", "device.bin")) != fpB ||
                File.ReadAllText(Path.Combine(left, "Left", "peer.txt")) != fpB ||
                File.ReadAllText(Path.Combine(right, "Right", "peer.txt")) != fpA ||
                File.Exists(Path.Combine(left, "Left", "clipboard.enabled")) ||
                !File.Exists(Path.Combine(right, "Right", "clipboard.enabled")))
                throw new Exception("Pairing config");
            Console.WriteLine("Pairing, identity and clipboard preferences PASS");
        }
        finally
        {
            if (Directory.Exists(temp)) Directory.Delete(temp, true);
        }
    }
    static void Test()
    {
        if (Marshal.SizeOf(typeof(Bridge.Input)) != 40)
            throw new Exception("INPUT");
        foreach (int n in new[] { 1366, 1920, 2560, 3840, 7680 })
            for (int i = 0; i < n; i++)
            {
                int scaled = Bridge.Normalize(i - 3840, -3840, n);
                if (scaled * n / 65536 != i)
                    throw new Exception("scale");
            }
        string name = "Test" + Guid.NewGuid().ToString("N"), left, right;
        var k = Key(out left);
        var k2 = Key(out right);
        var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                                               PipeOptions.Asynchronous, 262144, 262144);
        var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        var thread = new Thread(delegate() {
            try
            {
                server.WaitForConnection();
                using (var w = new Wire(server, false, k2, left))
                {
                    for (int i = 0; i < 3; i++)
                        Bridge.WriteClip(w, Bridge.ReceiveClip(w));
                    for (int i = 0; i < 100; i++)
                    {
                        var data = Bridge.ReceiveClip(w);
                        if (data[1] != (byte)i)
                            throw new Exception("order");
                        Bridge.WriteClip(w, data);
                        if (Bridge.Ack(w, (byte)(i == 0 ? 2 : 1)) != 1)
                            throw new Exception("reverse ACK");
                    }
                }
            }
            catch (Exception e)
            {
                Console.WriteLine(e);
                Environment.Exit(1);
            }
        });
        thread.IsBackground = true;
        thread.Start();
        client.Connect(2000);
        Console.WriteLine("connected");
        using (var w = new Wire(client, true, k, right))
        {
            Console.WriteLine("handshake");
            Bridge.WriteClip(w, null);
            if (Bridge.ReceiveClip(w) != null)
                throw new Exception();
            string str = "中文剪贴板测试 123\r\n✓";
            Bridge.WriteClip(w, Bridge.PackText(str));
            Bridge.ApplyClip(Bridge.ReceiveClip(w), delegate(DataObject o) {
                if (o.GetText() != str)
                    throw new Exception("unicode");
            });
            Console.WriteLine("text");
            using (var bmp = new Bitmap(1920, 1080))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.Clear(Color.Blue);
                    g.FillRectangle(Brushes.Red, 0, 0, 110, 110);
                }
                Random rnd = new Random(1);
                for (int i = 0; i < 120000; i++)
                    bmp.SetPixel(rnd.Next(120, 1920), rnd.Next(1080), Color.FromArgb(rnd.Next()));
                var buf = Bridge.PackImage(bmp);
                Console.WriteLine(buf.Length);
                if (buf.Length < 131072)
                    throw new Exception("test size");
                Bridge.WriteClip(w, buf);
                var ret = Bridge.ReceiveClip(w);
                if (Convert.ToBase64String(Wire.Hash(buf)) != Convert.ToBase64String(Wire.Hash(ret)))
                    throw new Exception("transport");
                Bridge.ApplyClip(ret, delegate(DataObject o) {
                    var b = (Bitmap)o.GetImage();
                    var dib = Bridge.Dib(b);
                    if (BitConverter.ToInt32(dib, 4) != 1920 || BitConverter.ToInt32(dib, 8) != 1080 ||
                        BitConverter.ToInt16(dib, 14) != 24)
                        throw new Exception("DIB");
                    if (b.Width != 1920 || b.GetPixel(10, 10).ToArgb() != Color.Red.ToArgb() ||
                        !o.GetDataPresent("PNG", false) ||
                        !o.GetDataPresent("TwinBridge.Clipboard.Remote.v1", false))
                        throw new Exception("image");
                });
            }
            for (int i = 0; i < 100; i++)
            {
                Bridge.WriteClip(w, new byte[] { 84, (byte)i });
                if (Bridge.ReceiveClip(w)[1] != i || Bridge.Ack(w, 1) != (i == 0 ? 2 : 1))
                    throw new Exception("ACK");
            }
            if (Bridge.AcceptIncoming(true, true, 5, 5) || !Bridge.AcceptIncoming(false, true, 7, 7) ||
                Bridge.AcceptIncoming(false, false, 8, 7))
                throw new Exception("conflict");
            Console.WriteLine("100 exchanges, retry signal and conflict rules PASS");
        }
        thread.Join();
        Console.WriteLine("PASS");
    }
}
