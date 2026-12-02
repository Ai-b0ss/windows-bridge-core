$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$appId = 'FF.WindowsBridge'
$appKey = 'HKCU:\Software\Classes\AppUserModelId\' + $appId
if (-not (Test-Path -LiteralPath $appKey)) {
    # Register only Bridge's own passive notification identity.
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\Classes\AppUserModelId\' + $appId)
    try { $key.SetValue('DisplayName', 'Windows Bridge', [Microsoft.Win32.RegistryValueKind]::String) }
    finally { $key.Dispose() }
}

[Windows.UI.Notifications.ToastNotifier, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.UI.Notifications.NotificationSetting, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId)
$setting = $notifier.Setting
if ($null -ne $setting -and $setting -ne [Windows.UI.Notifications.NotificationSetting]::Enabled) {
    throw 'TOAST_DISABLED'
}

$body = [Security.SecurityElement]::Escape($env:FF_CHROME_FLASH_TOAST_TEXT)
$xml = [Windows.Data.Xml.Dom.XmlDocument]::new()
$xml.LoadXml(@"
<toast>
  <visual><binding template="ToastGeneric"><text>Windows Bridge</text><text>$body</text></binding></visual>
  <audio silent="true"/>
</toast>
"@)
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
$notifier.Show($toast)
