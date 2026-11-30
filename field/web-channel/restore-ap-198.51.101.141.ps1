#requires -Version 5.1
# AX1800MI .77 pilot only. Usage: powershell.exe -File .\restore_stock.ps1
# Requires the AP's web administrator password; preserves /etc/gecoos/rssi77 data.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http

$baseUri = 'http://198.51.101.141'
$api = '/cgi-bin/api/admin/'
$sessionId = [guid]::NewGuid().ToString('N')
$proofName = 'rssi77-restore-' + $sessionId + '.txt'
$webAgent = 'JIKE-rssi77-restore/1'
$handler = New-Object System.Net.Http.HttpClientHandler
$handler.UseProxy = $false
$handler.AllowAutoRedirect = $false
$client = New-Object System.Net.Http.HttpClient -ArgumentList $handler
$client.Timeout = [TimeSpan]::FromSeconds(8)
$null = $client.DefaultRequestHeaders.TryAddWithoutValidation('User-Agent', $webAgent)

function Get-PilotResponse([string]$Path, [hashtable]$Form) {
    if ($Path -notin @(
        ($api+'oeminfo'), ($api+'getrandom'), ($api+'sysauth'), ($api+'status/overview?status=1'),
        ($api+'network/sta_kick'), ($api+'system/reboot'), ('/'+$proofName)
    )) { throw 'Unexpected AP endpoint.' }
    $response = $null
    $body = $null
    try {
        if ($null -eq $Form) {
            $response = $client.GetAsync($baseUri+$Path).GetAwaiter().GetResult()
        } else {
            $pairs = foreach ($key in $Form.Keys) {
                [uri]::EscapeDataString([string]$key) + '=' + [uri]::EscapeDataString([string]$Form[$key])
            }
            $body = New-Object System.Net.Http.StringContent -ArgumentList @(
                ($pairs -join '&'), [Text.Encoding]::UTF8, 'application/x-www-form-urlencoded'
            )
            $response = $client.PostAsync($baseUri+$Path, $body).GetAwaiter().GetResult()
        }
        if ([int]$response.StatusCode -ne 200) { throw ('AP HTTP status ' + [int]$response.StatusCode) }
        $content = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if ($Path -eq ('/'+$proofName)) { return $content.Trim() }
        $result = $content | ConvertFrom-Json
        if ($result.PSObject.Properties['ret'] -and [string]$result.ret -ne '1') {
            throw 'AP rejected the request. Check the password and AP status.'
        }
        return $result
    } finally {
        if ($null -ne $response) { $response.Dispose() }
        if ($null -ne $body) { $body.Dispose() }
    }
}

function Connect-Pilot([Security.SecureString]$Password) {
    $oem = Get-PilotResponse ($api+'oeminfo')
    if ($oem.model_old -cne 'AX1800MI') { throw 'Wrong AP model before login.' }
    $challenge = (Get-PilotResponse ($api+'getrandom')).random
    if ($challenge -cnotmatch '^[0-9A-Za-z]{8,128}$') { throw 'Invalid login challenge.' }
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
    $md5 = [Security.Cryptography.MD5]::Create()
    $bytes = $null
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($challenge + [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr))
        $digest = [BitConverter]::ToString($md5.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
        $null = Get-PilotResponse ($api+'sysauth') @{username='root'; password=$digest}
    } finally {
        if ($null -ne $bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
        $md5.Dispose()
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
    }
    $device = Get-PilotResponse ($api+'status/overview?status=1')
    if ($device.model_old -cne 'AX1800MI' -or $device.version -cne '7.1_2022032400' -or
        $device.lan.ipaddr -ne '198.51.101.141' -or $device.lan.mac -ine '02:00:00:00:00:04') {
        throw 'Pilot IP, MAC, model or firmware mismatch.'
    }
}

# The vendor interface has no file-management verb. The only parameters below are
# a fixed stage and a locally generated proof filename; no user shell input is accepted.
function Invoke-PilotStage([ValidateSet('Disarm','Verify')][string]$Stage) {
    $guard = @'
stock=54171772269e778d3133174dcb6e5d677539e501a1cef2c975ca6a61fbda2319;
module=/lib/modules/4.4.60/umac.ko;
hook=/lib/wifi/00-rssi77.sh;
base=/etc/gecoos/rssi77;
hash() { sha256sum "$1" 2>/dev/null | cut -d ' ' -f 1; };
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; };
[ "$(cat /sys/class/net/br-lan/address)" = 02:00:00:00:00:04 ] &&
[ "$(cat /sys/devices/soc0/serial_number)" = 3035843670 ] &&
[ "$(uname -r)" = 4.4.60 ] && [ "$(hash "/rom$module")" = "$stock" ] &&
absent "/rom$hook" || { echo IDENTITY_OR_ROM_MISMATCH; exit 1; };
boot=$(cat /proc/sys/kernel/random/boot_id) || { echo BOOT_ID_UNAVAILABLE; exit 1; };
'@
    if ($Stage -eq 'Disarm') {
        $phase = @'
if ! absent "$hook"; then
    [ ! -L "$hook" ] && [ "$(hash "$hook")" = 713696a1ed5a71c89bc9b055a4d638fd471c308440579d797388bfc3e546c287 ] ||
        { echo UNEXPECTED_HOOK_PRESERVED; exit 1; };
fi;
rm -f /lib/wifi/00-rssi77.sh &&
rm -f /etc/gecoos/rssi77/armed /etc/gecoos/rssi77/booting &&
sync &&
absent "$hook" && absent "$base/armed" && absent "$base/booting" ||
    { echo DISARM_FAILED; exit 1; };
echo "DISARMED $boot";
'@
    } else {
        $phase = @'
absent "$hook" && absent "$base/armed" && absent "$base/booting" &&
absent /tmp/rssi77-bound && absent /tmp/rssi77-driver-ready &&
[ -d /sys/module/umac ] && [ -d /sys/class/net/ath0 ] &&
[ "$(hash "$module")" = "$stock" ] &&
! grep -Fq ' /lib/modules/4.4.60/umac.ko ' /proc/mounts ||
    { echo VERIFY_PENDING_OR_FAILED; exit 1; };
echo "STOCK $boot";
'@
    }
    $proofPath = '/tmp/www/' + $proofName
    # AP runs BusyBox ash. Preserve newlines inside the fixed snippets even on Windows.
    $command = ('rssi_no_iface >/dev/null 2>&1; ( ' + $guard + "`n" + $phase +
        ' ) >' + $proofPath + ' 2>/dev/null; #').Replace("`r", '')
    $form = @{mac='02:00:00:00:00:00'; ifname=$command}
    try {
        $null = Get-PilotResponse ($api+'network/sta_kick') $form
        $proof = Get-PilotResponse ('/'+$proofName)
        $expected = if ($Stage -eq 'Disarm') { 'DISARMED' } else { 'STOCK' }
        if ($proof -cnotmatch ('^'+$expected+' ([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$')) {
            # Never echo arbitrary HTML/error output or tokens.
            if ($proof -cin @('IDENTITY_OR_ROM_MISMATCH','UNEXPECTED_HOOK_PRESERVED','DISARM_FAILED','BOOT_ID_UNAVAILABLE')) {
                throw ("AP fixed check failed: " + $proof)
            }
            throw 'The AP has not confirmed the expected driver state.'
        }
        return $Matches[1]
    } finally {
        $cleanup = @{mac='02:00:00:00:00:00'; ifname=('rssi_no_iface >/dev/null 2>&1; rm -f '+$proofPath+'; #')}
        try { $null = Get-PilotResponse ($api+'network/sta_kick') $cleanup } catch {}
    }
}

$password = $null
try {
    Write-Host 'Restoring only AX1800MI 198.51.101.141. This AP will reboot. Pilot data and backups are kept.'
    $password = Read-Host 'AP administrator password' -AsSecureString
    Connect-Pilot $password
    $originalBoot = Invoke-PilotStage Disarm
    Write-Host 'ROM verified; pilot boot hook and enable flags removed. Requesting one reboot.'
    try { $null = Get-PilotResponse ($api+'system/reboot') @{reboot='yes'} }
    catch { Write-Host 'Reboot response interrupted. Waiting for proof of a new boot.' }
    $deadline = [DateTime]::UtcNow.AddMinutes(6)
    do {
        Start-Sleep -Seconds 8
        try {
            Connect-Pilot $password
            $newBoot = Invoke-PilotStage Verify
            if ($newBoot -ne $originalBoot) {
                Write-Host 'Stock driver verified on a new boot. Wi-Fi interface is up and pilot hook/flags are absent.'
                return
            }
        } catch {
            # Management may return before the WLAN modules have finished loading.
        }
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'Rollback was disarmed but the new boot and stock driver could not be verified within six minutes.'
} finally {
    if ($null -ne $password) { $password.Dispose() }
    $client.Dispose()
}
