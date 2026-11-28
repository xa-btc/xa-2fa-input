namespace TwoFactorInput;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        ApplicationConfiguration.Initialize();
        DarkTheme.Initialize();
        using var mutex = new Mutex(true, @"Local\TwoFactorInput.Desktop", out bool created);
        if (!created)
        {
            MessageBox.Show("2FA Input is already open. Select it from your taskbar.", "2FA Input");
            return;
        }
        var vault = new Vault(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "2FA Input", "vault.dat"));
        List<SavedEntry> entries;
        try { entries = vault.Load(); }
        catch
        {
            MessageBox.Show("The saved entries could not be opened. Your files have not been changed.\n\nMake sure you are using the Windows account that saved them. A previous encrypted copy may be available as vault.dat.bak.\n\nData folder: " + Path.GetDirectoryName(vault.Path), "Unable to open saved entries", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }
        Application.Run(new MainForm(vault, entries));
    }
}
