using System;
using System.IO;
using System.IO.Pipes;

using System.Security.Cryptography;
using System.Security.Principal;
using System.Security.AccessControl;
using System.Collections.Generic;
using System.Collections.Concurrent;

using System.Drawing;

using System.Threading;
using System.Windows.Forms;
using System.Runtime.InteropServices;
using T = System.Threading.Thread;

[assembly:System.Reflection.AssemblyVersion("3.4.0.0")]
[assembly:System.Reflection.AssemblyDescription("双屏桥 · 局域网键鼠共享")]
class Wire : IDisposable
{

    Stream s;
    BinaryReader r;
    BinaryWriter w;
    byte[] send, recv;
    long tx, rx;
    public static byte[] Hash(byte[] b)
    {
        using (var h = SHA256.Create()) return h.ComputeHash(b);
    }
    static byte[] Join(params byte[][] bs)
    {
        using (var m = new MemoryStream())
        {
            foreach (var b in bs)
                m.Write(b, 0, b.Length);
            return m.ToArray();
        }
    }
    static byte[] Mac(byte[] k, byte[] b)
    {
        using (var h = new HMACSHA256(k)) return h.ComputeHash(b);
    }
    static bool Eq(byte[] a, byte[] b)
    {
        if (a.Length != b.Length)
            return false;
        int x = 0;
        for (int i = 0; i < a.Length; i++)
            x |= a[i] ^ b[i];
        return x == 0;
    }
    byte[] Read(int n)
    {
        var b = r.ReadBytes(n);
        if (b.Length != n)
            throw new EndOfStreamException();
        return b;
    }

    public Wire(Stream stream, bool host, byte[] key, string pin)
    {
        s = stream;
        // Independent read buffer: drain available pipe bytes in one network read.
        // Writes always go directly to the original duplex pipe.
        r = new BinaryReader(new BufferedStream(s, 16384));
        w = new BinaryWriter(s);
        using (var priv = CngKey.Import(key, CngKeyBlobFormat.EccPrivateBlob)) using (
            var ec = new ECDiffieHellmanCng(priv))
        {
            var pub = ec.PublicKey.ToByteArray();
            var salt = new byte[32];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(salt);
            w.Write(Join(pub, salt));
            w.Flush();
            var other = Read(pub.Length);
            var n = Read(32);
            var peer = Convert.ToBase64String(Hash(other));
            if (peer != pin)
                throw new IOException("对端身份不符");
            using (var pk = CngKey.Import(other, CngKeyBlobFormat.EccPublicBlob))
            {
                var shared = ec.DeriveKeyMaterial(pk);

                var root = Mac(shared, host ? Join(salt, n) : Join(n, salt));
                send = Mac(root, new byte[] { (byte)(host ? 1 : 2) });
                recv = Mac(root, new byte[] { (byte)(host ? 2 : 1) });
            }
        }
        Put(new byte[] { 81 });
        var check = Get();
        if (check.Length != 1 || check[0] != 81)
            throw new IOException();
    }
    public void Put(byte[] b)
    {
        using (var a = Aes.Create())
        {
            a.Key = Mac(send, new byte[] { 0 });
            a.GenerateIV();
            using (var e = a.CreateEncryptor())
            {
                var blob = Join(a.IV, e.TransformFinalBlock(b, 0, b.Length));
                var tag = Mac(send, Join(BitConverter.GetBytes(tx++), blob));
                w.Write(Join(BitConverter.GetBytes(blob.Length), blob, tag));
                w.Flush();
            }
        }
    }
    public byte[] Get()
    {
        int len = r.ReadInt32();
        if (len < 32 || len > 131120)
            throw new IOException();
        var blob = Read(len);
        if (!Eq(Mac(recv, Join(BitConverter.GetBytes(rx++), blob)), Read(32)))
            throw new IOException();
        using (var a = Aes.Create())
        {
            a.Key = Mac(recv, new byte[] { 0 });
            byte[] iv = new byte[16];
            Array.Copy(blob, iv, 16);
            a.IV = iv;
            using (var d = a.CreateDecryptor()) return d.TransformFinalBlock(blob, 16, len - 16);
        }
    }
    public void Dispose()
    {
        s.Dispose();
    }
}

class Bridge : Control
{
    static readonly string devices = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TwinBridgeCommunity");
    static bool host = File.Exists(Path.Combine(devices, "Left", "device.bin"));
    static string root = Path.Combine(devices, host ? "Left" : "Right");
    readonly bool left = host;
    string ip;
    byte[] key;
    string pin = "";
    volatile bool online, closing;
    volatile int pulse;
    volatile BlockingCollection<byte[]> q;
    static void Run(ThreadStart a)
    {
        new T(a) { IsBackground = true }.Start();
    }
    void UI(Action a)
    {
        try
        {
            BeginInvoke(a);
        }
        catch
        {
        }
    }
    static byte[] Packet(int kind, params int[] values)
    {
        var p = new byte[1 + 4 * values.Length];
        p[0] = (byte)kind;
        Buffer.BlockCopy(values, 0, p, 1, p.Length - 1);
        return p;
    }
    static int V(byte[] p, int i)
    {
        return BitConverter.ToInt32(p, 1 + i * 4);
    }
    void Post(byte[] p)
    {
        var queue = q;
        if (queue != null && !queue.TryAdd(p))
        {
            online = false;
            pulse = unchecked(Environment.TickCount - 10000);
        }
    }
    static void State(string text)
    {
        try
        {
            File.WriteAllText(Path.Combine(root, "status.txt"),
                              "TwinBridge 3.4 · " + (host ? "左侧" : "右侧") + " · " + text + " · " +
                                  DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
        }
        catch
        {
        }
    }
    [STAThread]
    static void Main(string[] args)
    {
        SetProcessDPIAware();
        try
        {
            if (!File.Exists(Path.Combine(root, "device.bin")) ||
                !File.Exists(Path.Combine(root, "peer.txt")))
            {
                Application.EnableVisualStyles();
                using (var wizard = new Pairing(devices))
                    if (wizard.ShowDialog() != DialogResult.OK) return;
                host = File.Exists(Path.Combine(devices, "Left", "device.bin"));
                root = Path.Combine(devices, host ? "Left" : "Right");
            }
            var k = ProtectedData.Unprotect(File.ReadAllBytes(Path.Combine(root, "device.bin")), null,
                                            DataProtectionScope.CurrentUser);
            bool first;
            using (var mutex = new Mutex(true, "TwinBridgeCommunityV1" + host, out first))
            {
                if (!first)
                    return;
                using (var bridge = new Bridge(k))
                {
                    try
                    {
                        bridge.Start();
                        Application.Run();
                    }
                    finally
                    {
                        bridge.Stop();
                    }
                }
            }
        }
        catch (Exception e)
        {
            State("无法启动 " + e.GetType().Name);
        }
    }
    static NamedPipeServerStream Server(string name)
    {
        var sec = new PipeSecurity();
        sec.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User, PipeAccessRights.FullControl,
                                             AccessControlType.Allow));
        sec.AddAccessRule(
            new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                               PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                                         PipeOptions.Asynchronous, 262144, 262144, sec);
    }
    static NamedPipeClientStream Client(string addr, string name)
    {
        var c = new NamedPipeClientStream(addr, name, PipeDirection.InOut, PipeOptions.Asynchronous,
                                          TokenImpersonationLevel.Identification);
        try
        {
            c.Connect(1800);
            return c;
        }
        catch
        {
            c.Dispose();
            throw;
        }
    }
    Stream Connect(bool clip)
    {
        string name = clip ? "TwinBridgeCommunityV5Clipboard" : "TwinBridgeCommunityV4Control";
        if (host)
            return Client(ip, name);
        var s = Server(name);
        try
        {
            s.WaitForConnection();
            return s;
        }
        catch
        {
            s.Dispose();
            throw;
        }
    }
    Wire Open(bool clip = false)
    {
        var s = Connect(clip);
        try
        {
            using (var timeout = new System.Threading.Timer(delegate {
                try
                {
                    s.Dispose();
                }
                catch
                {
                }
            }, null, 6000, -1))
            {
                var x = new Wire(s, host, key, pin);
                byte id = (byte)(clip ? 7 : 1);
                x.Put(new byte[] { id });
                if (x.Get()[0] != id)
                    throw new IOException();
                return x;
            }
        }
        catch
        {
            s.Dispose();
            throw;
        }
    }
    sealed class Inbox
    {
        public readonly BlockingCollection<byte[]> events = new BlockingCollection<byte[]>(1024);
        public int scheduled;
        public byte[] pending;
    }
    void Schedule(Inbox box, BlockingCollection<byte[]> session)
    {
        if (Interlocked.Exchange(ref box.scheduled, 1) != 0)
            return;
        UI(delegate {
            try
            {
                for (int i = 0;
                     i < 64 && online && q == session && (box.pending != null || box.events.Count != 0); i++)
                {
                    HandlePacket(Next(box.events, ref box.pending, 0));
                }
            }
            catch
            {
                Home(-1);
            }
            finally
            {
                Interlocked.Exchange(ref box.scheduled, 0);
                if (q == session && online && (box.pending != null || box.events.Count != 0))
                    Schedule(box, session);
            }
        });
    }
    void Loop()
    {
        while (!closing)
        {
            try
            {
                using (var x = Open())
                {
                    var box = new Inbox();
                    var queue = new BlockingCollection<byte[]>(2048);
                    q = queue;
                    pulse = Environment.TickCount;
                    UI(delegate {
                        confirmed = false;
                        Reset(-1, false);
                    });
                    online = true;
                    State("已连接");
                    Run(delegate {
                        try
                        {
                            byte[] pendingPacket = null;
                            while (q == queue)
                            {
                                x.Put(Next(queue, ref pendingPacket));
                            }
                        }
                        catch
                        {
                            try
                            {
                                x.Dispose();
                            }
                            catch
                            {
                            }
                        }
                    });
                    using (var timer = new System.Threading.Timer(delegate {
                        if (q == queue && (!online || unchecked(Environment.TickCount - pulse) > 2000))
                            try
                            {
                                x.Dispose();
                            }
                            catch
                            {
                            }
                    }, null, 500, 500))
                    {
                        while (!closing)
                        {
                            var p = x.Get();
                            pulse = Environment.TickCount;
                            if (p[0] != 0)
                            {
                                if (!box.events.TryAdd(p))
                                    throw new IOException("backlog");
                                Schedule(box, queue);
                            }
                        }
                    }
                }
            }
            catch (Exception e)
            {
                bool wasOnline = online;
                online = false;
                q = null;
                if (wasOnline)
                {
                    UI(delegate {
                        confirmed = false;
                        Reset(-1, false);
                    });
                    State("等待重连");
                }
                if (e is CryptographicException)
                    State("密钥错误");
            }
            T.Sleep(900);
        }
    }
    delegate IntPtr Hook(int code, IntPtr msg, IntPtr data);
    [DllImport("user32")]
    static extern bool SetProcessDPIAware();
    [DllImport("user32")]
    static extern IntPtr SetWindowsHookEx(int id, Hook h, IntPtr m, uint t);
    [DllImport("kernel32")]
    static extern IntPtr GetModuleHandle(string n);
    [DllImport("user32")]
    static extern bool UnhookWindowsHookEx(IntPtr h);
    [DllImport("user32")]
    static extern IntPtr CallNextHookEx(IntPtr h, int n, IntPtr w, IntPtr l);
    [DllImport("user32")]
    static extern short GetAsyncKeyState(int v);
    // Use one input stream for pointer movement and mouse buttons, including during capture.
    [StructLayout(LayoutKind.Sequential)]
    internal struct MouseInput
    {
        public int dx, dy, data, flags, time;
        public UIntPtr extra;
    }
    [StructLayout(LayoutKind.Sequential)]
    internal struct Input
    {
        public uint type;
        public MouseInput mouse;
    }
    [DllImport("user32", SetLastError = true)]
    static extern uint SendInput(uint count, Input[] input, int size);
    internal static int Normalize(int pos, int start, int size)
    {
        return (int)Math.Max(0L, Math.Min(65535L, ((long)(pos - start) * 65536 + 32768) / Math.Max(1, size)));
    }
    bool Pointer(int flags, int data, int x = 0, int y = 0)
    {
        Input i = new Input();
        i.mouse.flags = flags;
        i.mouse.data = data;
        if ((flags & 1) != 0)
        {
            i.mouse.dx = Normalize(x, area.Left, area.Width);
            i.mouse.dy = Normalize(y, area.Top, area.Height);
            i.mouse.flags |= 0x8000 | 0x4000;
        }
        return SendInput(1, new[] { i }, Marshal.SizeOf(typeof(Input))) == 1;
    }
    [DllImport("user32")]
    static extern uint GetClipboardSequenceNumber();
    const int MaxClip = 32 * 1024 * 1024, ChunkSize = 131072;
    const string Marker = "TwinBridge.Clipboard.Remote.v1";
    static void ClipState(string state)
    {
        try
        {
            File.WriteAllText(Path.Combine(root, "clipboard-status.txt"),
                              state + " · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
        }
        catch
        {
        }
    }
    internal static byte[] PackImage(Image pic)
    {
        if (pic == null || (long)pic.Width * pic.Height > 36000000)
            return null;
        using (var ms = new MemoryStream())
        {
            ms.WriteByte(2);
            pic.Save(ms, System.Drawing.Imaging.ImageFormat.Png);
            return ms.Length <= MaxClip ? ms.ToArray() : null;
        }
    }
    internal static byte[] PackText(string t)
    {
        if (String.IsNullOrEmpty(t) || t.Length > 2000000)
            return null;
        return System.Text.Encoding.UTF8.GetBytes("T" + t);
    }
    [DllImport("user32", SetLastError = true)]
    static extern bool OpenClipboard(IntPtr owner);
    [DllImport("user32")]
    static extern bool CloseClipboard();
    [DllImport("user32")]
    static extern bool EmptyClipboard();
    [DllImport("user32")]
    static extern bool IsClipboardFormatAvailable(uint id);
    [DllImport("user32", CharSet = CharSet.Unicode)]
    static extern uint RegisterClipboardFormat(string name);
    [DllImport("user32")]
    static extern IntPtr GetClipboardData(uint id);
    [DllImport("user32")]
    static extern IntPtr SetClipboardData(uint id, IntPtr data);
    [DllImport("kernel32")]
    static extern IntPtr GlobalAlloc(uint f, UIntPtr n);
    [DllImport("kernel32")]
    static extern IntPtr GlobalLock(IntPtr ptr);
    [DllImport("kernel32")]
    static extern bool GlobalUnlock(IntPtr ptr);
    [DllImport("kernel32")]
    static extern IntPtr GlobalFree(IntPtr ptr);
    [DllImport("kernel32")]
    static extern UIntPtr GlobalSize(IntPtr ptr);
    static uint pngFormat = RegisterClipboardFormat("PNG"), markFormat = RegisterClipboardFormat(Marker);
    static bool Has(string format)
    {
        return IsClipboardFormatAvailable(RegisterClipboardFormat(format));
    }
    static byte[] BytesFrom(uint format, int limit)
    {
        var ptr = GetClipboardData(format);
        if (ptr == IntPtr.Zero)
            return null;
        ulong size = GlobalSize(ptr).ToUInt64();
        if (size == 0 || size > (ulong)limit)
            return null;
        var data = GlobalLock(ptr);
        if (data == IntPtr.Zero)
            return null;
        try
        {
            var b = new byte[(int)size];
            Marshal.Copy(data, b, 0, b.Length);
            return b;
        }
        finally
        {
            GlobalUnlock(ptr);
        }
    }
    static bool BlockedText(string f)
    {
        uint id = RegisterClipboardFormat(f);
        if (!IsClipboardFormatAvailable(id))
            return false;
        var flag = BytesFrom(id, 128);
        return flag == null || flag.Length < 4 || BitConverter.ToInt32(flag, 0) == 0;
    }
    static byte[] ReadClip()
    {
        if (!OpenClipboard(IntPtr.Zero))
            throw new IOException("busy");
        byte[] raw = null;
        Bitmap bmp = null;
        try
        {
            if (IsClipboardFormatAvailable(markFormat))
                return null;
            bool image = IsClipboardFormatAvailable(pngFormat) || IsClipboardFormatAvailable(2) ||
                         IsClipboardFormatAvailable(8) || IsClipboardFormatAvailable(17);
            if (Has("ExcludeClipboardContentFromMonitorProcessing"))
            {
                ClipState("跳过受保护内容");
                return null;
            }
            if (image && !(IsClipboardFormatAvailable(13) && Has("HTML Format") &&
                           !IsClipboardFormatAvailable(pngFormat)))
            {
                raw = BytesFrom(pngFormat, MaxClip - 1);
                if (raw == null || raw.Length < 24 || raw[0] != 137 || raw[1] != 80 || raw[2] != 78 ||
                    raw[3] != 71)
                {
                    raw = null;
                    var hb = GetClipboardData(2);
                    if (hb == IntPtr.Zero)
                        throw new IOException("bitmap");
                    bmp = Image.FromHbitmap(hb);
                }
            }
            else
            {
                if (IsClipboardFormatAvailable(15) || !IsClipboardFormatAvailable(13))
                {
                    ClipState("未同步文件或不支持的格式");
                    return null;
                }
                if (BlockedText("CanUploadToCloudClipboard") || BlockedText("CanIncludeInClipboardHistory"))
                {
                    ClipState("跳过受保护文字");
                    return null;
                }
                var u = BytesFrom(13, 4000100);
                if (u == null)
                    throw new IOException("text");
                var t = System.Text.Encoding.Unicode.GetString(u);
                int end = t.IndexOf((char)0);
                return PackText(end < 0 ? t : t.Substring(0, end));
            }
        }
        finally
        {
            CloseClipboard();
        }
        if (raw != null)
        {
            var b = new byte[raw.Length + 1];
            b[0] = 2;
            Buffer.BlockCopy(raw, 0, b, 1, raw.Length);
            return b;
        }
        using (bmp)
        {
            var result = PackImage(bmp);
            if (result == null)
                ClipState("图片尺寸超限");
            return result;
        }
    }
    static IntPtr AllocBytes(byte[] b)
    {
        var h = GlobalAlloc(2, (UIntPtr)b.Length);
        if (h == IntPtr.Zero)
            throw new OutOfMemoryException();
        var p = GlobalLock(h);
        if (p == IntPtr.Zero)
        {
            GlobalFree(h);
            throw new IOException();
        }
        try
        {
            Marshal.Copy(b, 0, p, b.Length);
        }
        finally
        {
            GlobalUnlock(h);
        }
        return h;
    }
    static void Give(uint format, ref IntPtr ptr)
    {
        if (SetClipboardData(format, ptr) == IntPtr.Zero)
            throw new IOException("write");
        ptr = IntPtr.Zero;
    }
    internal static byte[] Dib(Bitmap bmp)
    {
        using (var stream = new MemoryStream())
        {
            bmp.Save(stream, System.Drawing.Imaging.ImageFormat.Bmp);
            byte[] bytes = stream.ToArray(), d = new byte[bytes.Length - 14];
            Buffer.BlockCopy(bytes, 14, d, 0, d.Length);
            return d;
        }
    }
    static void WriteNative(byte[] incoming, DataObject obj, IntPtr hwnd, uint expected)
    {
        bool image = incoming[0] == 2;
        byte[] main =
            image ? Dib((Bitmap)obj.GetImage()) : System.Text.Encoding.Unicode.GetBytes(obj.GetText() + "\0");
        IntPtr data = IntPtr.Zero, marker = IntPtr.Zero, png = IntPtr.Zero;
        try
        {
            data = AllocBytes(main);
            marker = AllocBytes(new byte[] { 1 });
            if (image)
            {
                byte[] bytes = new byte[incoming.Length - 1];
                Buffer.BlockCopy(incoming, 1, bytes, 0, bytes.Length);
                png = AllocBytes(bytes);
            }
            int n = 0;
            while (!OpenClipboard(hwnd))
            {
                if (++n > 25)
                    throw new IOException("busy");
                T.Sleep(20);
            }
            try
            {
                if (GetClipboardSequenceNumber() != expected)
                    throw new InvalidOperationException("changed");
                if (!EmptyClipboard())
                    throw new IOException("empty");
                Give(image ? 8u : 13u, ref data);
                Give(markFormat, ref marker);
                if (image)
                    Give(pngFormat, ref png);
            }
            finally
            {
                CloseClipboard();
            }
            if (!IsClipboardFormatAvailable(image ? 8u : 13u))
                throw new IOException("verify");
        }
        finally
        {
            if (data != IntPtr.Zero)
                GlobalFree(data);
            if (marker != IntPtr.Zero)
                GlobalFree(marker);
            if (png != IntPtr.Zero)
                GlobalFree(png);
        }
    }
    internal static void ApplyClip(byte[] b, Action<DataObject> write)
    {
        var obj = new DataObject();
        obj.SetData(Marker, false, new MemoryStream(new byte[] { 1 }));
        if (b[0] == 84)
        {
            obj.SetText(System.Text.Encoding.UTF8.GetString(b, 1, b.Length - 1), TextDataFormat.UnicodeText);
            write(obj);
            return;
        }
        if (b[0] != 2 || b.Length < 25)
            throw new InvalidDataException();
        using (var ms = new MemoryStream(b, 1, b.Length - 1, false)) using (var pic = Image.FromStream(ms))
        {
            if ((long)pic.Width * pic.Height > 36000000)
                throw new InvalidDataException();
            using (var bmp =
                       new Bitmap(pic.Width, pic.Height, System.Drawing.Imaging.PixelFormat.Format24bppRgb))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.Clear(Color.White);
                    g.DrawImageUnscaled(pic, 0, 0);
                }
                obj.SetImage(bmp);
                using (var png = new MemoryStream(b, 1, b.Length - 1, false))
                {
                    obj.SetData("PNG", false, png);
                    write(obj);
                }
            }
        }
    }
    internal static void WriteClip(Wire wire, byte[] b)
    {
        int len = b == null ? 0 : b.Length;
        wire.Put(BitConverter.GetBytes(len));
        for (int i = 0; i < len; i += ChunkSize)
        {
            var chunk = new byte[Math.Min(ChunkSize, len - i)];
            Buffer.BlockCopy(b, i, chunk, 0, chunk.Length);
            wire.Put(chunk);
        }
    }
    internal static byte[] ReceiveClip(Wire wire)
    {
        var h = wire.Get();
        if (h.Length != 4)
            throw new IOException();
        int len = BitConverter.ToInt32(h, 0);
        if (len == 0)
            return null;
        if (len < 0 || len > MaxClip)
            throw new IOException();
        var b = new byte[len];
        for (int i = 0; i < len;)
        {
            var c = wire.Get();
            if (c.Length == 0 || c.Length > len - i)
                throw new IOException();
            Buffer.BlockCopy(c, 0, b, i, c.Length);
            i += c.Length;
        }
        return b;
    }
    // A transfer is committed only after the peer confirms the native write.
    // ACK 1=applied, 2=retry, 3=superseded. Local changes supersede old retries.
    internal static byte Ack(Wire wire, byte result)
    {
        wire.Put(new byte[] { result });
        var response = wire.Get();
        if (response.Length != 1 || response[0] > 3)
            throw new IOException("ack");
        return response[0];
    }
    internal static bool AcceptIncoming(bool fromLeft, bool sending, uint current, uint seen)
    {
        return current == seen && (!sending || !fromLeft);
    }
    IntPtr clipOwner;
    void ClipLoop()
    {
        {
            var hwnd = clipOwner;
            uint seen = GetClipboardSequenceNumber();
            byte[] pending = null;
            int attempts = 0, created = 0;

            while (!closing)
            {
                if (!online)
                {
                    T.Sleep(200);
                    continue;
                }
                try
                {
                    using (var wire = Open(true))
                    {
                        var session = q;
                        ClipState("已连接");
                        int alive = Now;
                        using (var timeout = new System.Threading.Timer(delegate {
                            if (q != session || Age(Volatile.Read(ref alive)) > 15000)
                                try
                                {
                                    wire.Dispose();
                                }
                                catch
                                {
                                }
                        }, null, 1000, 1000))
                        {
                            while (online && q == session)
                            {
                                Volatile.Write(ref alive, Now);
                                uint now = GetClipboardSequenceNumber();
                                if (now != seen)
                                {
                                    pending = null;
                                    attempts = 0;
                                    T.Sleep(18);
                                    now = GetClipboardSequenceNumber();
                                    try
                                    {
                                        var data = ReadClip();
                                        if (GetClipboardSequenceNumber() == now)
                                        {
                                            seen = now;
                                            pending = data;
                                            created = Now;
                                        }
                                    }
                                    catch (Exception e)
                                    {
                                        ClipState("读取重试 " + e.GetType().Name);
                                        T.Sleep(45);
                                    }
                                }
                                if (pending != null && (Age(created) > 15000 || attempts >= 6))
                                {
                                    pending = null;
                                    ClipState("未确认，请重新复制");
                                }
                                byte[] send = pending, incoming;
                                if (host)
                                {
                                    WriteClip(wire, send);
                                    incoming = ReceiveClip(wire);
                                }
                                else
                                {
                                    incoming = ReceiveClip(wire);
                                    WriteClip(wire, send);
                                }
                                byte result = 0;
                                if (incoming != null)
                                {
                                    if (online && session == q &&
                                        AcceptIncoming(!host, send != null, GetClipboardSequenceNumber(),
                                                       seen))
                                    {
                                        try
                                        {
                                            ApplyClip(incoming, delegate(DataObject o) {
                                                WriteNative(incoming, o, hwnd, seen);
                                            });
                                            // Re-read the sequence on the next round. The marker suppresses
                                            // echo.
                                            pending = null;
                                            result = 1;
                                            ClipState(incoming[0] == 2 ? "已接收图片" : "已接收文字");
                                        }
                                        catch (InvalidOperationException)
                                        {
                                            result = 3;
                                            ClipState("已保留本地新复制内容");
                                        }
                                        catch (Exception e)
                                        {
                                            result = 2;
                                            ClipState("写入重试 " + e.GetType().Name);
                                        }
                                    }
                                    else
                                        result = 3;
                                }
                                if (send != null || incoming != null)
                                {
                                    byte ack = Ack(wire, result);
                                    if (send != null && result != 1)
                                    {
                                        if (ack == 1)
                                        {
                                            pending = null;
                                            ClipState(send[0] == 2 ? "对端已写入图片" : "对端已写入文字");
                                        }
                                        else if (ack == 3)
                                        {
                                            pending = null;
                                            ClipState("对方已有更新内容");
                                        }
                                        else
                                        {
                                            attempts++;
                                            T.Sleep(65);
                                        }
                                    }
                                }
                                if (host)
                                    T.Sleep(35);
                            }
                        }
                    }
                }
                catch (Exception e)
                {
                    ClipState("等待重连 " + e.GetType().Name);
                    T.Sleep(600);
                }
            }
        }
    }
    // Only the message-loop thread changes ownership or injects input.
    enum Mode
    {
        Local,
        Pending,
        Sending,
        Receiving
    }
    Mode mode;
    int lastAck, pingTime, requested, cooldown, edgeTick, chordTime, buttons, mouseMask;
    bool confirmed, armed, edge, eat, chord;
    Point center, remote;
    Rectangle area;
    Hook mh, kh;
    IntPtr mouse, keyhook;
    System.Windows.Forms.Timer watch;
    Dictionary<int, int[]> keys = new Dictionary<int, int[]>();
    static int Now
    {
        get {
            return Environment.TickCount;
        }
    }
    static int Age(int then)
    {
        return unchecked(Now - then);
    }
    bool Ready()
    {
        return online && confirmed && Age(lastAck) < 1100 && Age(pulse) < 1100 && q != null;
    }
    static bool Down(int k)
    {
        return GetAsyncKeyState(k) < 0;
    }
    static bool Busy()
    {
        return Down(1) || Down(2) || Down(4) || Down(5) || Down(6) || Down(16) || Down(17) || Down(18) ||
               Down(91) || Down(92);
    }
    static int ScaleY(Rectangle a, int y)
    {
        return Math.Max(0, Math.Min(65535, (int)((y - a.Top) * 65535L / Math.Max(1, a.Height - 1))));
    }
    static int Y(Rectangle a, int v)
    {
        return a.Top + (int)(v * (a.Height - 1L) / 65535);
    }
    int Border(int inset)
    {
        return left ? area.Right - 1 - inset : area.Left + inset;
    }
    int Distance(int x)
    {
        return left ? area.Right - 1 - x : x - area.Left;
    }
    [DllImport("user32")]
    static extern bool SetCursorPos(int x, int y);
    [DllImport("user32")]
    static extern bool GetCursorPos(out Point pt);
    [StructLayout(LayoutKind.Sequential)]
    struct KeyData
    {
        public ushort vk, scan;
        public int flags, time;
        public UIntPtr extra;
    }
    [StructLayout(LayoutKind.Explicit, Size = 40)]
    struct KeyInput
    {
        [FieldOffset(0)]
        public uint type;
        [FieldOffset(8)]
        public KeyData key;
    }
    [DllImport("user32", EntryPoint = "SendInput")]
    static extern uint SendKeysNative(uint n, KeyInput[] b, int size);
    bool Key(int vk, int scan, int flags)
    {
        KeyInput k = new KeyInput();
        k.type = 1;
        k.key.vk = (ushort)vk;
        k.key.scan = (ushort)scan;
        k.key.flags = flags;
        return SendKeysNative(1, new[] { k }, 40) == 1;
    }
    void Release()
    {
        foreach (var k in keys.Values)
            Key(k[0], k[1], k[2] | 2);
        keys.Clear();
        foreach (var f in new[] { 2, 8, 32 })
            if ((buttons & f) != 0)
                Pointer(f * 2, 0);
        if ((buttons & 128) != 0)
            Pointer(256, 1);
        if ((buttons & 512) != 0)
            Pointer(256, 2);
        buttons = 0;
    }
    bool AttachInput()
    {
        if (mouse != IntPtr.Zero && keyhook != IntPtr.Zero)
            return true;
        mouse = SetWindowsHookEx(14, mh, GetModuleHandle(null), 0);
        keyhook = SetWindowsHookEx(13, kh, GetModuleHandle(null), 0);
        if (mouse != IntPtr.Zero && keyhook != IntPtr.Zero)
            return true;
        DetachInput();
        return false;
    }
    void DetachInput()
    {
        if (mouse != IntPtr.Zero)
        {
            UnhookWindowsHookEx(mouse);
            mouse = IntPtr.Zero;
        }
        if (keyhook != IntPtr.Zero)
        {
            UnhookWindowsHookEx(keyhook);
            keyhook = IntPtr.Zero;
        }
        eat = false;
    }
    // Local movement never waits for a low-level hook. Only sample the edge.
    void CheckEdge()
    {
        Point pos;
        if (!Ready() || !GetCursorPos(out pos))
        {
            edge = false;
            return;
        }
        int d = Distance(pos.X);
        if (d > 0)
        {
            edge = false;
            if (d > 5)
                armed = true;
            return;
        }
        if (Busy())
        {
            armed = edge = false;
            return;
        }
        if (!armed || Age(cooldown) < 300)
        {
            edge = false;
            return;
        }
        if (!edge)
        {
            edge = true;
            edgeTick = Now;
            return;
        }
        if (Age(edgeTick) >= 65)
        {
            armed = edge = false;
            Ask(pos.Y);
        }
    }
    void Reset(int y, bool tell)
    {
        Mode old = mode;
        mode = Mode.Local;
        cooldown = Now;
        armed = false;
        edge = false;
        chord = false;
        mouseMask = 0;
        DetachInput();
        if (old == Mode.Receiving)
            Release();
        if (old == Mode.Sending)
            SetCursorPos(Border(46), y < 0 ? center.Y : Y(area, y));
        if (tell && online && old != Mode.Local)
            Post(Packet(2, y));
    }
    void Home(int y)
    {
        Reset(y, true);
    }
    void Tick()
    {
        if (!online)
        {
            armed = edge = confirmed = false;
            if (mode != Mode.Local)
                Reset(-1, false);
            return;
        }
        if (mode == Mode.Local)
            CheckEdge();
        if (Age(pingTime) >= 150)
        {
            pingTime = Now;
            Post(Packet(7, pingTime));
        }
        if ((mode != Mode.Local && !Ready()) || (mode == Mode.Pending && Age(requested) > 450) ||
            (chord && Age(chordTime) > 550))
        {
            Home(-1);
        }
    }
    static void Note(string what)
    {
        Run(delegate {
            try
            {
                File.WriteAllText(Path.Combine(root, "switch-status.txt"),
                                  what + " · " + DateTime.Now.ToString("HH:mm:ss.fff"));
            }
            catch
            {
            }
        });
    }
    void Ask(int y)
    {
        if (!Ready() || Busy())
            return;
        requested = Now;
        mode = Mode.Pending;
        Note("发起切换");
        Post(Packet(1, ScaleY(area, y)));
    }
    void BeginSend()
    {
        if (mode != Mode.Pending)
            return;
        Point pos;
        if (!Ready() || Age(requested) > 450 || Busy() || !GetCursorPos(out pos) || Distance(pos.X) > 6)
        {
            Home(-1);
            return;
        }
        center = new Point(area.Left + area.Width / 2, area.Top + area.Height / 2);
        if (!AttachInput() || !SetCursorPos(center.X, center.Y))
        {
            Home(-1);
            return;
        }
        mode = Mode.Sending;
        Note("正在控制对端");
    }
    internal static Point Motion(Point origin, int x, int y)
    {
        return new Point(x - origin.X, y - origin.Y);
    }
    // Only merge adjacent movement packets. Button, key and handoff events are barriers.
    internal static byte[] Next(BlockingCollection<byte[]> queue, ref byte[] pending, int wait = 400)
    {
        byte[] p = pending;
        pending = null;
        if (p == null && !queue.TryTake(out p, wait))
            return Packet(0);
        if (p[0] != 3)
            return p;
        int dx = V(p, 0), dy = V(p, 1);
        for (int i = 0; i < 32; i++)
        {
            byte[] next;
            if (!queue.TryTake(out next))
                break;
            if (next[0] != 3)
            {
                pending = next;
                break;
            }
            int x = V(next, 0), y = V(next, 1);
            if ((long)dx * x < 0 || (long)dy * y < 0)
            {
                pending = next;
                break;
            }
            dx += x;
            dy += y;
        }
        return Packet(3, dx, dy);
    }
    static int Flag(int m)
    {
        return m == 513   ? 2
               : m == 514 ? 4
               : m == 516 ? 8
               : m == 517 ? 16
               : m == 519 ? 32
               : m == 520 ? 64
               : m == 522 ? 2048
               : m == 523 ? 128
               : m == 524 ? 256
               : m == 526 ? 4096
                          : 0;
    }
    static int Mask(int f, int data)
    {
        return f == 2 || f == 4       ? 2
               : f == 8 || f == 16    ? 8
               : f == 32 || f == 64   ? 32
               : f == 128 || f == 256 ? (data == 2 ? 512 : 128)
                                      : 0;
    }
    static bool Press(int f)
    {
        return f == 2 || f == 8 || f == 32 || f == 128;
    }
    IntPtr Mouse(int n, IntPtr w, IntPtr l)
    {
        try
        {
            if (n >= 0 && (Marshal.ReadInt32(l, 12) & 1) == 0)
            {
                int m = w.ToInt32(), x = Marshal.ReadInt32(l), y = Marshal.ReadInt32(l, 4);
                if (mode != Mode.Local && !Ready())
                    Home(-1);
                if (mode == Mode.Receiving)
                {
                    // Hardware takes priority. Ignore one pixel of physical sensor noise.
                    if (m != 512 || Math.Abs(x - remote.X) + Math.Abs(y - remote.Y) > 2)
                        Home(-1);
                }
                else if (mode == Mode.Sending)
                {
                    if (m == 512)
                    {
                        Point origin;
                        if (!GetCursorPos(out origin))
                        {
                            Home(-1);
                            return (IntPtr)1;
                        }
                        var delta = Motion(origin, x, y);
                        if (delta.X != 0 || delta.Y != 0)
                            Post(Packet(3, delta.X, delta.Y));
                    }
                    else
                    {
                        int f = Flag(m), d = Marshal.ReadInt32(l, 8) >> 16;
                        if (f != 0)
                        {
                            int mask = Mask(f, d);
                            if (Press(f))
                                mouseMask |= mask;
                            else
                                mouseMask &= ~mask;
                            if ((mouseMask & 10) == 10)
                            {
                                if (!chord)
                                {
                                    chord = true;
                                    chordTime = Now;
                                }
                            }
                            else
                                chord = false;
                            Post(Packet(4, f, d));
                        }
                    }
                    return (IntPtr)1;
                }
            }
        }
        catch
        {
            Home(-1);
        }
        return CallNextHookEx(mouse, n, w, l);
    }
    IntPtr Keyboard(int n, IntPtr w, IntPtr l)
    {
        try
        {
            if (n >= 0 && (Marshal.ReadInt32(l, 8) & 16) == 0)
            {
                int vk = Marshal.ReadInt32(l), flags = Marshal.ReadInt32(l, 8);
                bool up = (flags & 128) != 0;
                if (vk == 123 && (mode != Mode.Local || eat))
                {
                    eat = !up;
                    if (!up)
                        Home(-1);
                    return (IntPtr)1;
                }
                if (mode == Mode.Receiving || !Ready())
                {
                    if (mode != Mode.Local)
                        Home(-1);
                }
                else if (mode == Mode.Sending)
                {
                    Post(Packet(5, vk, Marshal.ReadInt32(l, 4), (flags & 1) | (up ? 2 : 0)));
                    return (IntPtr)1;
                }
            }
        }
        catch
        {
            Home(-1);
        }
        return CallNextHookEx(keyhook, n, w, l);
    }
    void Denied()
    {
        Home(-1);
        Run(delegate { State("已连接 · 对端输入未被系统接受，已退回本机"); });
    }
    void HandlePacket(byte[] p)
    {
        int t = p[0];
        if (t == 7)
        {
            Post(Packet(8, V(p, 0)));
            return;
        }
        if (t == 8)
        {
            int stamp = V(p, 0);
            if (Age(stamp) >= 0 && Age(stamp) < 850)
            {
                lastAck = stamp;
                confirmed = true;
            }
            return;
        }
        if (t == 2)
        {
            Reset(V(p, 0), false);
            return;
        }
        if (t == 1)
        {
            if (mode != Mode.Local || !Ready() || Busy())
            {
                Note("本机忙，未接管");
                Reset(-1, false);
                Post(Packet(2, -1));
                return;
            }
            area = SystemInformation.VirtualScreen;
            remote = new Point(Border(28), Y(area, V(p, 0)));
            if (!AttachInput())
            {
                Note("输入初始化失败");
                Post(Packet(2, -1));
                return;
            }
            mode = Mode.Receiving;
            if (!Pointer(1, 0, remote.X, remote.Y))
            {
                Denied();
                return;
            }
            Note("收到对端控制");
            Post(Packet(6));
            return;
        }
        if (t == 6)
        {
            BeginSend();
            return;
        }
        if (mode != Mode.Receiving)
            return;
        if (!Ready())
        {
            Home(-1);
            return;
        }
        int a = V(p, 0), b = V(p, 1);
        if (t == 3)
        {
            int x = remote.X + a, y = Math.Max(area.Top, Math.Min(area.Bottom - 1, remote.Y + b));
            if (Distance(x) <= 0 && (left ? a > 0 : a < 0) && buttons == 0 && keys.Count == 0)
            {
                Home(ScaleY(area, y));
                return;
            }
            remote = new Point(Math.Max(area.Left, Math.Min(area.Right - 1, x)), y);
            if (!Pointer(1, 0, remote.X, remote.Y))
                Denied();
        }
        if (t == 4)
        {
            int mask = Mask(a, b);
            if (mask == 0 && a != 2048 && a != 4096)
            {
                Home(-1);
                return;
            }
            if (Press(a))
                buttons |= mask;
            // Anchor each button event to the last transmitted position.
            if (!Pointer(a | 1, (a == 128 || a == 256 || mask == 0) ? b : 0, remote.X, remote.Y))
            {
                Denied();
                return;
            }
            if (!Press(a))
                buttons &= ~mask;
        }
        if (t == 5)
        {
            int f = V(p, 2);
            if ((f & 2) == 0)
                keys[a] = new[] { a, b, f };
            if (!Key(a, b, f))
            {
                Denied();
                return;
            }
            if ((f & 2) != 0)
                keys.Remove(a);
        }
    }
    Bridge(byte[] k)
    {
        if (host)
        {
            ip = File.ReadAllText(Path.Combine(root, "address.txt")).Trim();
            System.Net.IPAddress addr;
            if (!System.Net.IPAddress.TryParse(ip, out addr) ||
                addr.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                throw new InvalidDataException("Invalid IPv4 address");
            ip = addr.ToString();
        }
        key = k;
        pin = File.ReadAllText(Path.Combine(root, "peer.txt")).Trim();
        if (Convert.FromBase64String(pin).Length != 32)
            throw new InvalidDataException();
    }
    void DisplayChange(object sender, EventArgs args)
    {
        UI(delegate {
            Home(-1);
            area = SystemInformation.VirtualScreen;
        });
    }
    void Start()
    {
        clipOwner = Handle;
        area = SystemInformation.VirtualScreen;
        Microsoft.Win32.SystemEvents.DisplaySettingsChanged += DisplayChange;
        mh = Mouse;
        kh = Keyboard;
        watch = new System.Windows.Forms.Timer { Interval = 16 };
        watch.Tick += delegate
        {
            Tick();
        };
        watch.Start();
        State("等待连接");
        Run(Loop);
        if (!File.Exists(Path.Combine(root, "clipboard.enabled")))
            return;
        var clipThread = new T(ClipLoop) { IsBackground = true };
        clipThread.SetApartmentState(ApartmentState.STA);
        clipThread.Start();
    }
    void Stop()
    {
        closing = true;
        online = false;
        if (watch != null)
            watch.Dispose();
        Home(-1);
        Microsoft.Win32.SystemEvents.DisplaySettingsChanged -= DisplayChange;
        DetachInput();
        State("已停止");
    }
}
