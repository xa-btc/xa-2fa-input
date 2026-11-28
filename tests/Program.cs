using System.Text;
using TwoFactorInput;

internal static class Program
{
    private static int assertions;
    private static void Check(bool condition, string label)
    {
        if (!condition) throw new Exception("Failed: " + label);
        assertions++;
    }

    [STAThread]
    private static void Main()
    {
        long[] times = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000];
        string[][] expected = [
            ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"],
            ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"],
            ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"]
        ];
        string[] algorithms = ["SHA1", "SHA256", "SHA512"];
        int[] lengths = [20, 32, 64];
        for (int a = 0; a < algorithms.Length; a++)
        {
            var config = new Totp(Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("1234567890", 7))[..lengths[a]]), algorithms[a], 8, 30);
            for (int t = 0; t < times.Length; t++) Check(config.Generate(times[t]) == expected[a][t], "RFC 6238 vector");
        }
        const string secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        Check(Totp.Parse(secret.ToLowerInvariant()).Generate(59) == "287082", "raw secret and default settings");
        Check(Totp.Parse("MY======").Key.SequenceEqual(new byte[] { 102 }), "Base32 padding");
        var uri = Totp.Parse("otpauth://totp/Test?secret=" + secret + "&algorithm=SHA256&digits=8&period=60");
        Check(uri.Algorithm == "SHA256" && uri.Digits == 8 && uri.Period == 60, "URI options");
        foreach (string invalid in new[] { "", "A", "MZ======", "123456", "otpauth://hotp/Test?secret=" + secret, "otpauth://totp/Test?secret=" + secret + "&period=0", "otpauth://totp/Test?secret=" + secret + "&secret=" + secret })
        {
            bool rejected = false;
            try { Totp.Parse(invalid); } catch (FormatException) { rejected = true; }
            Check(rejected, "reject invalid secret");
        }
        string temporary = Path.Combine(Path.GetTempPath(), "TwoFactorInputTests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temporary);
        try
        {
            var vault = new Vault(Path.Combine(temporary, "vault.dat"));
            var entry = new SavedEntry(Guid.NewGuid(), "Test nickname", secret);
            Check(vault.Load().Count == 0, "new vault");
            vault.Save([entry]);
            Check(vault.Load().Single() == entry, "encrypted round trip");
            string disk = Encoding.UTF8.GetString(File.ReadAllBytes(vault.Path));
            Check(!disk.Contains(secret) && !disk.Contains(entry.Nickname), "secret and nickname encrypted");
            vault.Save([entry with { Nickname = "Renamed" }]);
            Check(vault.Load().Single().Nickname == "Renamed", "update persisted");
            Check(new Vault(vault.Path + ".bak").Load().Single() == entry, "encrypted previous-copy recovery");
            vault.Save([]);
            Check(vault.Load().Count == 0, "delete persisted");
            File.WriteAllBytes(vault.Path, [1, 2, 3]);
            bool corruptRejected = false;
            try { vault.Load(); } catch { corruptRejected = true; }
            Check(corruptRejected && File.ReadAllBytes(vault.Path).SequenceEqual(new byte[] { 1, 2, 3 }), "corrupt vault preserved");

            ApplicationConfiguration.Initialize();
            DarkTheme.Initialize();
            var uiVault = new Vault(Path.Combine(temporary, "ui.dat"));
            using (var form = new MainForm(uiVault, []))
            {
                form.Show();
                Application.DoEvents();
                var nameBox = (TextBox)form.Controls.Find("Nickname", true).Single();
                var secretBox = (TextBox)form.Controls.Find("Secret", true).Single();
                var output = (Label)form.Controls.Find("Code", true).Single();
                var list = (ListBox)form.Controls.Find("SavedEntries", true).Single();
                nameBox.Text = "UI test entry";
                secretBox.Text = secret;
                FindButton(form, "Save entry").PerformClick();
                Check(uiVault.Load().Single().Nickname == "UI test entry", "UI save persists nickname");
                Check(output.Text == Totp.Parse(secret).Generate(DateTimeOffset.UtcNow.ToUnixTimeSeconds()), "UI shows current code");
                Check(secretBox.UseSystemPasswordChar, "secret masked");
                FindButton(form, "New / clear").PerformClick();
                Check(secretBox.Text == "" && output.Text == "------", "clear resets fields");
                list.SelectedIndex = 0;
                Check(secretBox.Text == secret && output.Text.Length == 6, "saved selection generates code");
                secretBox.Text = "invalid";
                Check(output.Text == "------", "editing invalidates old code");
                form.Close();
            }
            using (var reopened = new MainForm(uiVault, uiVault.Load()))
            {
                reopened.Show();
                Application.DoEvents();
                var list = (ListBox)reopened.Controls.Find("SavedEntries", true).Single();
                Check(list.Items.Count == 1, "saved list restored after reopen");
                list.SelectedIndex = 0;
                Check(((TextBox)reopened.Controls.Find("Nickname", true).Single()).Text == "UI test entry", "reopened selection");
                if (Environment.GetEnvironmentVariable("TWOFA_PREVIEW_PATH") is { Length: > 0 } previewPath)
                {
                    using var preview = new System.Drawing.Bitmap(reopened.Width, reopened.Height);
                    reopened.DrawToBitmap(preview, reopened.ClientRectangle with { Width = reopened.Width, Height = reopened.Height });
                    preview.Save(previewPath, System.Drawing.Imaging.ImageFormat.Png);
                }
                reopened.Close();
            }
        }
        finally { Directory.Delete(temporary, true); }
        Console.WriteLine($"PASS: {assertions} checks covering RFC vectors, parsing, Windows encryption, persistence, corruption handling, and desktop save/select/reopen.");
    }

    private static Button FindButton(Control parent, string text)
    {
        foreach (Control child in parent.Controls)
        {
            if (child is Button button && button.Text == text) return button;
            try { return FindButton(child, text); } catch (KeyNotFoundException) { }
        }
        throw new KeyNotFoundException(text);
    }
}
