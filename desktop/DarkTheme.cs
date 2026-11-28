namespace TwoFactorInput;

public static class DarkTheme
{
    public static readonly Color Background = Color.FromArgb(20, 24, 33);
    public static readonly Color Surface = Color.FromArgb(28, 34, 46);
    public static readonly Color Text = Color.FromArgb(232, 237, 245);
    public static readonly Color Muted = Color.FromArgb(164, 179, 201);
    public static readonly Color Accent = Color.FromArgb(143, 190, 255);

    public static void Initialize()
    {
        // WinForms marks its native dark-mode support experimental in .NET 10.
#pragma warning disable WFO5001
        Application.SetColorMode(SystemColorMode.Dark);
#pragma warning restore WFO5001
    }

    public static void Apply(Control control)
    {
        control.BackColor = Background;
        control.ForeColor = Text;
        switch (control)
        {
            case TextBox input:
                input.BackColor = Surface;
                input.BorderStyle = BorderStyle.FixedSingle;
                break;
            case ListBox list:
                list.BackColor = Surface;
                list.BorderStyle = BorderStyle.FixedSingle;
                break;
            case Button button:
                button.UseVisualStyleBackColor = false;
                button.BackColor = Color.FromArgb(39, 52, 72);
                button.FlatStyle = FlatStyle.Flat;
                button.FlatAppearance.BorderColor = Color.FromArgb(74, 94, 121);
                button.FlatAppearance.MouseOverBackColor = Color.FromArgb(53, 72, 99);
                button.FlatAppearance.MouseDownBackColor = Color.FromArgb(63, 86, 120);
                break;
            case CheckBox checkbox:
                checkbox.UseVisualStyleBackColor = false;
                break;
        }
        foreach (Control child in control.Controls) Apply(child);
    }
}
