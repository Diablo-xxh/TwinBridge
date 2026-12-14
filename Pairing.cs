using System;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Windows.Forms;

internal sealed class Pairing : Form
{
    readonly string folder;
    readonly string identity;
    readonly RadioButton left = new RadioButton { Text = "本机在左侧", AutoSize = true };
    readonly RadioButton right = new RadioButton { Text = "本机在右侧", AutoSize = true };
    readonly TextBox address = new TextBox();
    readonly TextBox peer = new TextBox();
    readonly CheckBox share = new CheckBox { Text = "共享文字和图片剪贴板（两端均需勾选）", AutoSize = true };

    internal static string Fingerprint(string file)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(file));
        if (!File.Exists(file))
        {
            using (var ec = new ECDiffieHellmanCng(256))
            {
                var secret = ec.Key.Export(CngKeyBlobFormat.EccPrivateBlob);
                try
                {
                    var encrypted = ProtectedData.Protect(secret, null, DataProtectionScope.CurrentUser);
                    using (var output = File.Open(file, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        output.Write(encrypted, 0, encrypted.Length);
                }
                finally { Array.Clear(secret, 0, secret.Length); }
            }
        }
        var key = ProtectedData.Unprotect(File.ReadAllBytes(file), null, DataProtectionScope.CurrentUser);
        try
        {
            using (var device = CngKey.Import(key, CngKeyBlobFormat.EccPrivateBlob))
            using (var sha = SHA256.Create())
                return Convert.ToBase64String(sha.ComputeHash(device.Export(CngKeyBlobFormat.EccPublicBlob)));
        }
        finally { Array.Clear(key, 0, key.Length); }
    }

    internal static void Save(string folder, string identity, bool isLeft, string ip, string pin, bool share)
    {
        var root = Path.Combine(folder, isLeft ? "Left" : "Right");
        var other = Path.Combine(folder, isLeft ? "Right" : "Left");
        if (File.Exists(Path.Combine(other, "device.bin")))
            throw new IOException("另一侧已有配置，请先按说明重置配对。");
        pin = Convert.ToBase64String(Convert.FromBase64String(pin.Trim()));
        if (pin == Fingerprint(identity) || Convert.FromBase64String(pin).Length != 32)
            throw new InvalidDataException("请填写另一台电脑的完整指纹。");
        IPAddress addr = null;
        if (isLeft && (!IPAddress.TryParse(ip.Trim(), out addr) ||
            addr.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(addr) ||
            ip.Trim() != addr.ToString() || addr.Equals(IPAddress.Any)))
            throw new InvalidDataException("左侧电脑需要填写右侧电脑的局域网 IPv4 地址。");
        Directory.CreateDirectory(root);
        var peerFile = Path.Combine(root, "peer.txt");
        if (File.Exists(peerFile) && File.ReadAllText(peerFile).Trim() != pin)
            throw new IOException("已保存的指纹不同，请先核对设备。");
        var target = Path.Combine(root, "device.bin");
        if (target != identity) File.Move(identity, target);
        if (isLeft) File.WriteAllText(Path.Combine(root, "address.txt"), addr.ToString());
        var flag = Path.Combine(root, "clipboard.enabled");
        if (share) File.WriteAllText(flag, "enabled");
        else if (File.Exists(flag)) File.Delete(flag);
        File.WriteAllText(peerFile, pin);
    }

    void Place(Control c, int x, int y, int width, int height)
    {
        c.SetBounds(x, y, width, height);
        Controls.Add(c);
    }

    void Caption(string text, int y)
    {
        Place(new Label { Text = text, AutoSize = false }, 24, y, 540, 26);
    }

    internal Pairing(string baseDir)
    {
        folder = baseDir;
        Text = "TwinBridge 双屏桥  |  首次配对";
        Font = new Font("Microsoft YaHei UI", 10);
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(590, 486);
        MaximizeBox = false;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.White;
        ForeColor = Color.FromArgb(27, 50, 65);
        var l = Path.Combine(folder, "Left", "device.bin");
        var r = Path.Combine(folder, "Right", "device.bin");
        identity = File.Exists(l) ? l : File.Exists(r) ? r : Path.Combine(folder, "pending.bin");
        var fp = Fingerprint(identity);
        Caption("1   选择本机的位置。两台电脑各选一侧。", 22);
        Place(left, 24, 53, 150, 26);
        Place(right, 190, 53, 150, 26);
        Caption("2   右侧电脑的 IPv4 地址（左侧填写，右侧显示候选地址）", 96);
        Place(address, 24, 125, 542, 28);
        string candidates = "";
        try
        {
            foreach (var a in Dns.GetHostAddresses(Dns.GetHostName()))
                if (a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a))
                    candidates += (candidates == "" ? "" : "   /   ") + a.ToString();
        }
        catch (SocketException) { }
        right.CheckedChanged += delegate {
            address.ReadOnly = right.Checked;
            address.Text = right.Checked ? candidates : "";
        };
        if (identity == l || identity == r)
        {
            left.Checked = identity == l;
            right.Checked = identity == r;
            left.Enabled = right.Enabled = false;
        }
        Caption("3   用可信方式交换下面的公钥指纹，核对两块屏幕。", 172);
        var own = new TextBox { ReadOnly = true, Text = fp, Font = new Font("Consolas", 10) };
        var copy = new Button { Text = "复制指纹" };
        Place(own, 24, 202, 428, 29);
        Place(copy, 462, 199, 104, 32);
        copy.Click += delegate {
            try { Clipboard.SetText(fp); }
            catch { own.Focus(); own.SelectAll(); MessageBox.Show("请用 Ctrl+C 复制选中的指纹。"); }
        };
        Caption("4   粘贴另一台电脑的指纹", 250);
        Place(peer, 24, 278, 542, 28);
        Place(share, 24, 330, 540, 27);
        Caption("配对后两端可互相控制。若开启同步，敏感内容也可能传到对端。", 363);
        var start = new Button { Text = "确认配对并启动", BackColor = Color.Teal,
            ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
        Place(start, 370, 413, 196, 44);
        start.Click += delegate {
            if (!left.Checked && !right.Checked) { MessageBox.Show("请选择本机位置。"); return; }
            try
            {
                Save(folder, identity, left.Checked, address.Text, peer.Text, share.Checked);
                DialogResult = DialogResult.OK;
            }
            catch (FormatException) { MessageBox.Show("请检查对方的完整指纹。"); }
            catch (Exception e) { MessageBox.Show(e.Message, Text); }
        };
    }
}
