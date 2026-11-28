# 2FA Input

Generate time-based authenticator codes offline from a Base32 secret or an `otpauth://totp/` link. Codes refresh using your computer's clock.

## Windows desktop

With the .NET 10 SDK installed, run the app from the project directory:

```powershell
dotnet run --project .\desktop\TwoFactorInput.csproj
```

Paste a secret and choose **Generate** for one-time use, or enter a nickname and choose **Save entry**. Select a saved entry to see its current code.

![Desktop app showing a saved test entry, masked secret, and current code](docs/screenshots/desktop.png)

Windows encrypts saved nicknames and secrets for the current user in `%LOCALAPPDATA%\2FA Input\vault.dat`. The previous version, `vault.dat.bak`, can contain deleted entries. To recover it, close the app, preserve the original vault, and copy a known-good backup to `vault.dat` under the same Windows account.

## Browser

Open `index.html` locally with `totp.js` alongside it. Paste a secret and choose **Generate code**. The browser keeps the secret in memory for the session.

![Browser generator showing a masked test secret and code countdown](docs/screenshots/browser.png)

## Test and publish

Run the Windows tests or build a standalone x64 executable in `app/2FA Input.exe`:

```powershell
dotnet run --project .\tests\Tests.csproj -c Release
dotnet publish .\desktop\TwoFactorInput.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false -o .\app
```

## License

[AGPL-3.0-or-later](LICENSE)
