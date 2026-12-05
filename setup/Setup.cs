// Watchtower Setup: a small launcher. It unpacks the app to a temp folder, then runs
// "Watchtower.exe --installer", which shows the glass installer and copies itself to Program Files.
// Build: see build.ps1 (csc with payload.zip embedded as a resource).
using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;

static class Setup
{
    [STAThread]
    static int Main(string[] args)
    {
        // An update started from inside Watchtower hands us its working folder, which is the install folder.
        // Windows can't delete a folder that is some program's current folder, so the old files were removed
        // but the folder itself wasn't, and the update stopped half way. Never stand in it.
        try { Directory.SetCurrentDirectory(Path.GetTempPath()); } catch { }
        bool quiet = false, relaunch = false;
        foreach (string a in args) { string s = a.ToLowerInvariant(); if (s == "/quiet" || s == "/s" || s == "--quiet" || s == "/silent") quiet = true; if (s == "/relaunch" || s == "--relaunch") relaunch = true; }

        string tmp = Path.Combine(Path.GetTempPath(), "WatchtowerSetup-" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Exception err = null;
        Splash splash = null;
        Thread work = new Thread(() =>
        {
            try { Unpack(tmp); } catch (Exception e) { err = e; }
            if (splash != null) splash.BeginInvoke((Action)(() => splash.Close()));
        });

        if (quiet) { work.Start(); work.Join(); }
        else
        {
            Application.EnableVisualStyles();
            splash = new Splash();
            splash.Shown += (s, e) => work.Start();
            Application.Run(splash);
            work.Join();
        }

        if (err != null)
        {
            if (!quiet) MessageBox.Show("Watchtower Setup could not unpack its files.\n\n" + err.Message, "Watchtower Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
            TryDelete(tmp);
            return 1;
        }

        int code = 0;
        try
        {
            var psi = new ProcessStartInfo(Path.Combine(tmp, "Watchtower.exe"), (quiet ? "--installer --quiet" : "--installer") + (relaunch ? " --relaunch" : "")) { UseShellExecute = false, WorkingDirectory = tmp };
            using (var p = Process.Start(psi)) { p.WaitForExit(); code = p.ExitCode; }
        }
        catch (Exception e)
        {
            if (!quiet) MessageBox.Show("Watchtower Setup could not start.\n\n" + e.Message, "Watchtower Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
            code = 1;
        }
        // The installer may have launched the installed app, which is a different folder; this one is ours to remove.
        for (int i = 0; i < 10 && Directory.Exists(tmp); i++) { TryDelete(tmp); if (Directory.Exists(tmp)) Thread.Sleep(700); }
        return code;
    }

    static void Unpack(string dir)
    {
        Directory.CreateDirectory(dir);
        using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip"))
        {
            if (s == null) throw new Exception("The setup file is damaged (no payload). Download it again.");
            using (var zip = new ZipArchive(s, ZipArchiveMode.Read))
            {
                string root = Path.GetFullPath(dir) + Path.DirectorySeparatorChar;
                foreach (ZipArchiveEntry e in zip.Entries)
                {
                    string dst = Path.GetFullPath(Path.Combine(dir, e.FullName));
                    if (!dst.StartsWith(root, StringComparison.OrdinalIgnoreCase)) continue;
                    if (e.FullName.EndsWith("/") || e.FullName.EndsWith("\\")) { Directory.CreateDirectory(dst); continue; }
                    Directory.CreateDirectory(Path.GetDirectoryName(dst));
                    e.ExtractToFile(dst, true);
                }
            }
        }
    }

    static void TryDelete(string dir) { try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { } }
}

// A small dark rounded splash with a sliding glow bar while the files unpack.
class Splash : Form
{
    readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 16 };
    float t;
    public Splash()
    {
        FormBorderStyle = FormBorderStyle.None; StartPosition = FormStartPosition.CenterScreen; ShowInTaskbar = true;
        Size = new Size(380, 150); BackColor = Color.FromArgb(14, 17, 23); Text = "Watchtower Setup"; DoubleBuffered = true; TopMost = true;
        try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
        using (var gp = Round(new Rectangle(0, 0, Width, Height), 18)) Region = new Region(gp);
        timer.Tick += (s, e) => { t += 0.012f; if (t > 1.4f) t = -0.4f; Invalidate(); };
        timer.Start();
    }
    static GraphicsPath Round(Rectangle r, int d)
    {
        var p = new GraphicsPath();
        p.AddArc(r.X, r.Y, d, d, 180, 90); p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90); p.AddArc(r.X, r.Bottom - d, d, d, 90, 90); p.CloseFigure();
        return p;
    }
    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics; g.SmoothingMode = SmoothingMode.AntiAlias; g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
        using (var bg = new LinearGradientBrush(ClientRectangle, Color.FromArgb(28, 34, 48), Color.FromArgb(12, 14, 20), 60f)) g.FillRectangle(bg, ClientRectangle);
        using (var glow = new GraphicsPath()) { glow.AddEllipse(-80, -120, 300, 240); using (var pg = new PathGradientBrush(glow) { CenterColor = Color.FromArgb(60, 150, 180, 255), SurroundColors = new[] { Color.FromArgb(0, 150, 180, 255) } }) g.FillPath(pg, glow); }
        using (var pen = new Pen(Color.FromArgb(40, 255, 255, 255))) using (var gp = Round(new Rectangle(0, 0, Width - 1, Height - 1), 18)) g.DrawPath(pen, gp);
        // shield
        var s = new PointF[] { new PointF(40, 36), new PointF(58, 43), new PointF(58, 57), new PointF(40, 74), new PointF(22, 57), new PointF(22, 43) };
        using (var pen = new Pen(Color.FromArgb(235, 240, 248), 2.2f) { LineJoin = LineJoin.Round }) g.DrawPolygon(pen, s);
        using (var f1 = new Font("Segoe UI Semibold", 15f)) using (var f2 = new Font("Segoe UI", 9.5f))
        {
            TextRenderer.DrawText(g, "Watchtower", f1, new Point(74, 33), Color.FromArgb(242, 245, 249));
            TextRenderer.DrawText(g, "Preparing setup...", f2, new Point(76, 62), Color.FromArgb(160, 170, 185));
        }
        var track = new Rectangle(24, 108, Width - 48, 4);
        using (var b = new SolidBrush(Color.FromArgb(30, 255, 255, 255))) g.FillRectangle(b, track);
        int w = 110; int x = track.X + (int)(t * track.Width) - w / 2;
        var bar = Rectangle.Intersect(new Rectangle(x, track.Y, w, track.Height), track);
        if (bar.Width > 0) using (var lb = new LinearGradientBrush(new Rectangle(x, track.Y, w, track.Height), Color.FromArgb(0, 255, 255, 255), Color.White, 0f) { Blend = new Blend { Positions = new[] { 0f, .5f, 1f }, Factors = new[] { 0f, 1f, 0f } } }) g.FillRectangle(lb, bar);
    }
    protected override void OnFormClosed(FormClosedEventArgs e) { timer.Stop(); base.OnFormClosed(e); }
}
