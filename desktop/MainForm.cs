using System.Security.Cryptography;

namespace TwoFactorInput;

public sealed class MainForm : Form
{
    private readonly Vault vault;
    private List<SavedEntry> entries;
    private readonly ListBox saved = new() { Dock = DockStyle.Fill, IntegralHeight = false, Name = "SavedEntries" };
    private readonly TextBox nickname = new() { Dock = DockStyle.Fill, PlaceholderText = "Example: Personal email", MaxLength = 100, Name = "Nickname" };
    private readonly TextBox secret = new() { Dock = DockStyle.Fill, UseSystemPasswordChar = true, PlaceholderText = "Base32 secret or otpauth:// link", MaxLength = 16384, Name = "Secret" };
    private readonly CheckBox show = new() { Text = "Show secret", AutoSize = true };
    private readonly Label code = new() { Text = "------", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter, Font = new Font("Consolas", 34, FontStyle.Bold), Name = "Code" };
    private readonly Label countdown = new() { Text = "Paste a secret or choose a saved entry", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter };
    private readonly Label status = new() { Dock = DockStyle.Fill, AutoEllipsis = true, Name = "Status" };
    private readonly Button copy = Button("Copy code");
    private readonly Button rename = Button("Rename");
    private readonly Button delete = Button("Delete");
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 250 };
    private Totp? active;
    private Guid? selectedId;
    private bool loading;

    public MainForm(Vault vault, List<SavedEntry> entries)
    {
        this.vault = vault;
        this.entries = entries;
        Text = "2FA Input";
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(790, 560);
        MinimumSize = new Size(760, 580);
        AutoScaleMode = AutoScaleMode.Dpi;
        Font = new Font("Segoe UI", 10);
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(20), ColumnCount = 2, RowCount = 1 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 235));
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        Controls.Add(root);
        var left = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4, Padding = new Padding(0, 0, 18, 0) };
        left.RowStyles.Add(new RowStyle(SizeType.Absolute, 35));
        left.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        left.RowStyles.Add(new RowStyle(SizeType.Absolute, 46));
        left.RowStyles.Add(new RowStyle(SizeType.Absolute, 46));
        left.Controls.Add(new Label { Text = "Saved entries", AutoSize = true, Font = new Font(Font, FontStyle.Bold) }, 0, 0);
        left.Controls.Add(saved, 0, 1);
        var manage = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false };
        manage.Controls.AddRange([rename, delete]);
        left.Controls.Add(manage, 0, 2);
        var add = Button("New / clear");
        add.Dock = DockStyle.Fill;
        left.Controls.Add(add, 0, 3);
        root.Controls.Add(left, 0, 0);
        var right = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 12 };
        foreach (int height in new[] { 32, 24, 38, 26, 38, 32, 48, 84, 30, 46, 40 })
            right.RowStyles.Add(new RowStyle(SizeType.Absolute, height));
        right.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        right.Controls.Add(new Label { Text = "Authenticator", AutoSize = true, Font = new Font(Font.FontFamily, 15, FontStyle.Bold) }, 0, 0);
        right.Controls.Add(new Label { Text = "Nickname", AutoSize = true }, 0, 1);
        right.Controls.Add(nickname, 0, 2);
        right.Controls.Add(new Label { Text = "2FA secret / hash", AutoSize = true }, 0, 3);
        right.Controls.Add(secret, 0, 4);
        right.Controls.Add(show, 0, 5);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false };
        var generate = Button("Generate");
        var save = Button("Save entry");
        actions.Controls.AddRange([generate, save]);
        right.Controls.Add(actions, 0, 6);
        right.Controls.Add(code, 0, 7);
        right.Controls.Add(countdown, 0, 8);
        copy.Anchor = AnchorStyles.Top;
        right.Controls.Add(copy, 0, 9);
        right.Controls.Add(status, 0, 10);
        var footer = new Label { Text = "Saved secrets are encrypted for your Windows account.\nCodes use your computer's clock. Nothing is sent online.", Dock = DockStyle.Fill, Font = new Font(Font.FontFamily, 9) };
        right.Controls.Add(footer, 0, 11);
        root.Controls.Add(right, 1, 0);
        DarkTheme.Apply(this);
        code.ForeColor = DarkTheme.Accent;
        code.BackColor = DarkTheme.Surface;
        status.ForeColor = countdown.ForeColor = footer.ForeColor = DarkTheme.Muted;
        AcceptButton = generate;

        saved.SelectedIndexChanged += (_, _) => SelectEntry();
        secret.TextChanged += (_, _) => { if (!loading) { StopCode(); status.Text = "Generate to use the edited secret; Save entry to keep it."; } };
        show.CheckedChanged += (_, _) => secret.UseSystemPasswordChar = !show.Checked;
        generate.Click += (_, _) => GenerateCode();
        save.Click += (_, _) => SaveEntry();
        add.Click += (_, _) => ClearEntry();
        rename.Click += (_, _) => RenameEntry();
        delete.Click += (_, _) => DeleteEntry();
        copy.Click += (_, _) => CopyCode();
        timer.Tick += (_, _) => RefreshCode();
        FormClosed += (_, _) => { timer.Dispose(); StopCode(); secret.Clear(); };
        Populate(null);
        timer.Start();
    }

    private static Button Button(string text) => new() { Text = text, AutoSize = true, Height = 34, MinimumSize = new Size(85, 34), Padding = new Padding(6, 0, 6, 0) };

    private void StopCode()
    {
        if (active != null) CryptographicOperations.ZeroMemory(active.Key);
        active = null;
        code.Text = "------";
        copy.Enabled = false;
        countdown.Text = "Paste a secret or choose a saved entry";
    }

    private bool GenerateCode()
    {
        StopCode();
        try { active = Totp.Parse(secret.Text); RefreshCode(); status.Text = "Code refreshes automatically."; return true; }
        catch (FormatException error) { status.Text = error.Message; return false; }
    }

    private void RefreshCode()
    {
        if (active == null) return;
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        code.Text = active.Generate(now);
        countdown.Text = $"New code in {active.Period - now % active.Period}s";
        copy.Enabled = true;
    }

    private void Populate(Guid? select)
    {
        loading = true;
        saved.Items.Clear();
        foreach (var entry in entries.OrderBy(e => e.Nickname, StringComparer.CurrentCultureIgnoreCase)) saved.Items.Add(entry);
        for (int i = 0; i < saved.Items.Count; i++) if (((SavedEntry)saved.Items[i]).Id == select) saved.SelectedIndex = i;
        loading = false;
        if (select != null) SelectEntry();
        rename.Enabled = delete.Enabled = saved.SelectedItem != null;
        if (active == null) copy.Enabled = false;
    }

    private void SelectEntry()
    {
        if (loading) return;
        if (saved.SelectedItem is not SavedEntry entry) { selectedId = null; rename.Enabled = delete.Enabled = false; return; }
        loading = true;
        selectedId = entry.Id;
        nickname.Text = entry.Nickname;
        secret.Text = entry.Secret;
        show.Checked = false;
        loading = false;
        rename.Enabled = delete.Enabled = true;
        GenerateCode();
    }

    private void ClearEntry()
    {
        saved.ClearSelected();
        selectedId = null;
        nickname.Clear();
        secret.Clear();
        show.Checked = false;
        StopCode();
        status.Text = "Enter a secret and a nickname to save a new entry.";
        nickname.Focus();
    }

    private bool Persist(List<SavedEntry> next)
    {
        try { vault.Save(next); entries = next; return true; }
        catch { MessageBox.Show(this, "Could not save your changes. Check that your local application data folder is writable and the disk has free space. Existing saved entries have not been replaced.", "Save failed", MessageBoxButtons.OK, MessageBoxIcon.Error); return false; }
    }

    private void SaveEntry()
    {
        string name = nickname.Text.Trim();
        if (name.Length == 0) { status.Text = "Enter a nickname before saving."; nickname.Focus(); return; }
        if (entries.Any(e => e.Id != selectedId && e.Nickname.Equals(name, StringComparison.OrdinalIgnoreCase))) { status.Text = "That nickname is already used. Choose a different name."; return; }
        if (!GenerateCode()) return;
        var existing = entries.FirstOrDefault(e => e.Id == selectedId);
        if (existing != null && existing.Secret != secret.Text.Trim() && MessageBox.Show(this, $"Replace the saved secret for '{existing.Nickname}'?", "Update secret", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        var entry = new SavedEntry(selectedId ?? Guid.NewGuid(), name, secret.Text.Trim());
        var next = entries.Where(e => e.Id != entry.Id).Append(entry).ToList();
        if (!Persist(next)) return;
        Populate(entry.Id);
        status.Text = "Saved. Select this nickname next time.";
    }

    private void RenameEntry()
    {
        if (saved.SelectedItem is not SavedEntry entry) return;
        using var dialog = new Form { Text = "Rename entry", ClientSize = new Size(360, 130), FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent, MinimizeBox = false, MaximizeBox = false, Font = Font };
        var input = new TextBox { Text = entry.Nickname, MaxLength = 100, Location = new Point(16, 18), Width = 328 };
        var ok = Button("Rename");
        ok.Location = new Point(150, 72);
        ok.DialogResult = DialogResult.OK;
        var cancel = Button("Cancel");
        cancel.Location = new Point(250, 72);
        cancel.DialogResult = DialogResult.Cancel;
        dialog.Controls.AddRange([input, ok, cancel]);
        DarkTheme.Apply(dialog);
        dialog.AcceptButton = ok;
        dialog.CancelButton = cancel;
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        string name = input.Text.Trim();
        if (name.Length == 0 || entries.Any(e => e.Id != entry.Id && e.Nickname.Equals(name, StringComparison.OrdinalIgnoreCase))) { status.Text = "Choose a non-empty nickname that is not already used."; return; }
        if (Persist(entries.Select(e => e.Id == entry.Id ? e with { Nickname = name } : e).ToList())) { Populate(entry.Id); status.Text = "Nickname updated."; }
    }

    private void DeleteEntry()
    {
        if (saved.SelectedItem is not SavedEntry entry) return;
        if (MessageBox.Show(this, $"Delete '{entry.Nickname}' from saved entries?", "Delete entry", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
        if (Persist(entries.Where(e => e.Id != entry.Id).ToList())) { ClearEntry(); Populate(null); status.Text = "Entry deleted."; }
    }

    private void CopyCode()
    {
        if (active == null) return;
        RefreshCode();
        try { Clipboard.SetText(code.Text); status.Text = "Code copied."; }
        catch { status.Text = "Clipboard is busy. Try Copy code again."; }
    }
}
