/*
 * Vigil Built-in Cheat-Harm & Stealer YARA Rules
 * License: GPL-3.0-or-later (part of Vigil)
 * Specifically targets harmful payloads hidden inside cheat loaders and game trainers.
 */

rule Vigil_Discord_Token_Stealer
{
    meta:
        description = "Detects Discord token theft targeting Local Storage leveldb or encrypted token prefixes"
        classification = "malicious"
        harm_category = "discord_token_theft"
    strings:
        $p1 = "discord\\Local Storage\\leveldb" nocase ascii wide
        $p2 = "discordcanary\\Local Storage\\leveldb" nocase ascii wide
        $p3 = "discordptb\\Local Storage\\leveldb" nocase ascii wide
        $tok = "dQw4w9WgXcQ:" ascii wide
        $api1 = "discord.com/api/v9/users/@me" nocase ascii wide
        $api2 = "discordapp.com/api/v9/users/@me" nocase ascii wide
    condition:
        ($p1 or $p2 or $p3) and ($tok or $api1 or $api2)
}

rule Vigil_Discord_Webhook_Exfiltration
{
    meta:
        description = "Detects embedded Discord webhook URLs commonly used by trojanized cheat loaders for data exfiltration"
        classification = "malicious"
        harm_category = "webhook_exfil"
    strings:
        $w1 = "discord.com/api/webhooks/" nocase ascii wide
        $w2 = "discordapp.com/api/webhooks/" nocase ascii wide
        $s1 = "Login Data" nocase ascii wide
        $s2 = "Local State" nocase ascii wide
        $s3 = "Local Storage\\leveldb" nocase ascii wide
        $s4 = "dQw4w9WgXcQ:" ascii wide
        $s5 = "cookies.sqlite" nocase ascii wide
        $s6 = "wallet.dat" nocase ascii wide
    condition:
        ($w1 or $w2) and any of ($s*)
}

rule Vigil_Telegram_Bot_Exfiltration
{
    meta:
        description = "Detects Telegram Bot API exfiltration endpoints paired with sensitive data targets"
        classification = "malicious"
        harm_category = "telegram_exfil"
    strings:
        $api = "api.telegram.org/bot" nocase ascii wide
        $m1 = "sendDocument" nocase ascii wide
        $m2 = "sendMessage" nocase ascii wide
        $t1 = "Login Data" nocase ascii wide
        $t2 = "Local State" nocase ascii wide
        $t3 = "Local Storage\\leveldb" nocase ascii wide
        $t4 = "wallet.dat" nocase ascii wide
        $t5 = "dQw4w9WgXcQ:" ascii wide
    condition:
        $api and ($m1 or $m2) and any of ($t*)
}

rule Vigil_Browser_Credential_Stealer
{
    meta:
        description = "Detects browser password/cookie database theft paired with DPAPI decryption"
        classification = "malicious"
        harm_category = "browser_credential_theft"
    strings:
        $b1 = "Chrome\\User Data" nocase ascii wide
        $b2 = "Edge\\User Data" nocase ascii wide
        $b3 = "BraveSoftware\\Brave-Browser" nocase ascii wide
        $b4 = "Opera Software\\Opera Stable" nocase ascii wide
        $b5 = "Firefox\\Profiles" nocase ascii wide
        $d1 = "Login Data" nocase ascii wide
        $d2 = "Local State" nocase ascii wide
        $d3 = "cookies.sqlite" nocase ascii wide
        $d4 = "logins.json" nocase ascii wide
        $dpapi = "CryptUnprotectData" ascii wide
        $k1 = "encrypted_key" nocase ascii wide
        $k2 = "password_value" nocase ascii wide
        $k3 = "encrypted_value" nocase ascii wide
        $k4 = "PK11SDR_Decrypt" nocase ascii wide
    condition:
        any of ($b*) and any of ($d1, $d4) and $dpapi and any of ($k*)
}

rule Vigil_Crypto_Clipboard_Clipper
{
    meta:
        description = "Detects clipboard hijackers that swap cryptocurrency wallet addresses"
        classification = "malicious"
        harm_category = "crypto_clipper"
    strings:
        $c1 = "GetClipboardData" ascii wide
        $c2 = "SetClipboardData" ascii wide
        $c3 = "AddClipboardFormatListener" ascii wide
        $c4 = "SetClipboardViewer" ascii wide
        $c5 = "GetClipboardSequenceNumber" ascii wide
        $w1 = "bc1q" ascii wide
        $w2 = "clipper" nocase ascii wide fullword
        $w3 = "monero" nocase ascii wide fullword
        $w4 = "ethereum" nocase ascii wide fullword
        $w5 = "bitcoin" nocase ascii wide fullword
    condition:
        $c1 and $c2 and any of ($c3, $c4, $c5) and 2 of ($w*)
}

rule Vigil_Crypto_Miner_Payload
{
    meta:
        description = "Detects embedded cryptocurrency mining pool protocols and XMRig/RandomX strings"
        classification = "malicious"
        harm_category = "crypto_miner"
    strings:
        $p1 = "stratum+tcp://" nocase ascii wide
        $p2 = "stratum+ssl://" nocase ascii wide
        $m1 = "xmrig" nocase ascii wide
        $m2 = "randomx" nocase ascii wide
        $m3 = "cryptonight" nocase ascii wide
        $m4 = "pool.supportxmr.com" nocase ascii wide
        $m5 = "nicehash.com" nocase ascii wide
    condition:
        ($p1 or $p2) and any of ($m*)
}

rule Vigil_Ransomware_Shadow_Wiper
{
    meta:
        description = "Detects ransomware shadow-copy deletion and recovery disabling commands"
        classification = "malicious"
        harm_category = "ransomware_pattern"
    strings:
        $v1 = "vssadmin delete shadows" nocase ascii wide
        $v2 = "wbadmin delete catalog" nocase ascii wide
        $v3 = "bcdedit /set {default} recoveryenabled no" nocase ascii wide
        $v4 = "wmic shadowcopy delete" nocase ascii wide
        $r1 = "YOUR FILES HAVE BEEN ENCRYPTED" nocase ascii wide
        $r2 = "README_DECRYPT" nocase ascii wide
    condition:
        2 of ($v*) or (any of ($v*) and any of ($r*))
}

rule Vigil_Stealer_Family_Markers
{
    meta:
        description = "Detects common commodity infostealer and RAT family markers often bundled in fake cheats"
        classification = "malicious"
        harm_category = "rat_stealer_family"
    strings:
        $f1 = "AsyncRAT" nocase ascii wide
        $f2 = "QuasarRAT" nocase ascii wide
        $f3 = "RemcosRAT" nocase ascii wide
        $f4 = "LummaC2" nocase ascii wide
        $f5 = "RedLineStealer" nocase ascii wide
        $f6 = "RaccoonStealer" nocase ascii wide
        $f7 = "VidarStealer" nocase ascii wide
        $f8 = "Stealc" nocase ascii wide fullword
        $f9 = "XWorm" nocase ascii wide fullword
        $c1 = "Login Data" nocase ascii wide
        $c2 = "Local Storage\\leveldb" nocase ascii wide
        $c3 = "vssadmin delete shadows" nocase ascii wide
        $c4 = "Add-MpPreference -ExclusionPath" nocase ascii wide
        $c5 = "Set-MpPreference -DisableRealtimeMonitoring" nocase ascii wide
        $c6 = "wallet.dat" nocase ascii wide
    condition:
        any of ($f*) and any of ($c*)
}
