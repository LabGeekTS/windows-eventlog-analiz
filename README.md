# Windows Event Log Analiz Scripti

Windows kompüterində və ya serverdə şübhəli fəaliyyəti axtaran PowerShell scripti: başqa IP-lərdən girişlər, parol seçmə cəhdləri, yeni hesablar, silinmiş loglar və s. Nəticəni HTML və CSV hesabatı kimi verir.

Script sistem ayarlarını dəyişmir və heç yerə məlumat göndərmir. O, logları oxuyur və yalnız hesabat qovluğu yaradır.

> ⚠️ **Status: beta.** Script hələ real Windows sistemində sınaqdan keçirilməyib. Əvvəlcə test kompüterində işlədin. Xəta görsəniz, **Issues** bölməsində yazın.

## Nəyi yoxlayır

| Sahə | Nə axtarır | Mənbə (Event ID) |
|---|---|---|
| Uğurlu girişlər | Başqa IP-dən RDP və şəbəkə girişləri | Security 4624; RDP logları 21, 25, 1149 |
| Uğursuz girişlər | Parol seçmə (brute force), bir IP-dən çox istifadəçini yoxlama (password spraying), ardınca uğurlu giriş | 4625 |
| Hesablar | Yeni, aktiv edilən, silinən və kilidlənən hesablar, parol sıfırlama, qrupa (məs. Administrators) əlavə | 4720, 4722, 4724, 4726, 4728, 4732, 4740, 4756 |
| Sistemdə qalma | Yeni servis, planlanmış tapşırıq, WMI abunəliyi | 7045, 4698, 106, 5861 |
| İzlərin silinməsi | Logların təmizlənməsi, audit siyasətinin dəyişməsi | 1102, 104, 4719 |
| Şübhəli əmrlər | Kodlanmış PowerShell, internetdən yükləmə, Defender və ya firewall-u zəiflətmə | 4104, 4688, 4624 (tip 9) |
| Microsoft Defender | Aşkarlanan təhdidlər, qorumanın söndürülməsi, istisnalar | 1116, 1117, 5001, 5007 |
| Hazırkı vəziyyət | Açıq şəbəkə əlaqələri, AnyDesk və TeamViewer kimi proqramlar, RDP-nin açıq olması | Canlı yoxlama |

## Tələblər

- Windows 10/11 və ya Windows Server 2016 və daha yeni
- Windows PowerShell 5.1
- Administrator hüququ

## Yükləmə

```powershell
git clone https://github.com/ISTIFADECI_ADI/windows-eventlog-analiz.git
cd windows-eventlog-analiz
```

Git yoxdursa, səhifədə **Code → Download ZIP** seçin və arxivi açın.

İnternetdən götürdüyünüz istənilən scripti işə salmazdan əvvəl oxuyun.

## İşə salma

PowerShell-i **"Run as administrator"** ilə açın, scriptin olduğu qovluğa keçin və yazın:

```powershell
powershell -ExecutionPolicy Bypass -File .\EventLog-Analiz.ps1
```

Nümunələr:

```powershell
# Son 30 gün
powershell -ExecutionPolicy Bypass -File .\EventLog-Analiz.ps1 -Days 30

# Tanıdığınız IP-ləri qeyd etməklə
powershell -ExecutionPolicy Bypass -File .\EventLog-Analiz.ps1 -TrustedIP "192.168.1.10,10.0.0.5"
```

### Parametrlər

| Parametr | Standart | İzah |
|---|---|---|
| `-Days` | 7 | Neçə günlük logu yoxlamaq (1–365) |
| `-TrustedIP` | boş | Tanıdığınız IP-lər. Onlardan uğurlu giriş tapıntı sayılmır, amma qoşulmalar cədvəlində qalır. Uğursuz cəhdlər yenə göstərilir |
| `-FailThreshold` | 5 | Neçə uğursuz cəhd parol seçmə sayılsın |
| `-WindowMinutes` | 10 | Həmin cəhdlərin sayıldığı vaxt aralığı (dəqiqə) |
| `-MaxEvents` | 50000 | Hər sorğuda oxunan maksimum hadisə sayı |
| `-OutDir` | scriptin yanı | Hesabatın yazılacağı qovluq |

## Nəticə

Scriptin yanında `EventAnaliz_TARIX_SAAT` qovluğu yaranır:

| Fayl | Məzmun |
|---|---|
| `hesabat.html` | Bütün nəticə. Brauzerdə açın |
| `tapintilar.csv` | Tapıntılar, ciddilik səviyyəsi ilə |
| `qosulmalar.csv` | Başqa IP-lərdən qoşulmalar |
| `ugursuz_girisler.csv` | Uğursuz giriş cəhdləri, mənbə üzrə |
| `aktiv_elaqeler.csv` | Hazırda açıq şəbəkə əlaqələri |

Məlumat olmayan bölmə üçün CSV faylı yaranmır. Hesabatdakı sözlər kodlaşdırma problemi olmasın deyə `ə`, `ş` kimi hərflərsiz yazılır.

### Səviyyələr

| Səviyyə | Nə etməli |
|---|---|
| **KRITIK** | Dərhal yoxlayın |
| **YUKSEK** | Eyni gün yoxlayın |
| **ORTA** | Baxın. Çox vaxt adi fəaliyyət olur |
| **ASAGI**, **INFO** | Məlumat üçün |

Tapıntı hələ sındırılma demək deyil. Sizin və ya administratorun öz girişləri də siyahıya düşür.

## Daha çox məlumat toplamaq (istəyə bağlı)

Bəzi hadisələr yalnız audit aktiv olanda yazılır. Aşağıdakı əmrlər **sistem ayarlarını dəyişir**. Onları administrator PowerShell-də işlədin:

```powershell
# Girişlər (4624, 4625)
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable

# Proses yaradılması (4688)
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable

# Planlanmış tapşırıqlar (4698)
auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable

# 4688 hadisəsinə komanda sətrini əlavə etmək
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

# PowerShell Script Block Logging (4104)
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
```

Domen mühitində bunları GPO ilə edin, yoxsa domen siyasəti yerli ayarı əvəz edə bilər:

- `Computer Configuration → Policies → Windows Settings → Security Settings → Advanced Audit Policy Configuration`
- `Administrative Templates → System → Audit Process Creation → Include command line in process creation events`
- `Administrative Templates → Windows Components → Windows PowerShell → Turn on PowerShell Script Block Logging`

> Komanda sətri və PowerShell qeydiyyatı aktiv olanda əmrlərdə yazılan parollar da loga düşə bilər. Loglara kimin baxa bildiyini nəzərə alın.

## Şübhəli nəsə tapdınızsa

1. Vaxta, IP-yə və istifadəçiyə baxın. Bu, siz və ya administrator ola bilərmi?
2. Deyilsə, kompüteri şəbəkədən ayırın, amma söndürməyin.
3. Logları saxlayın:
   ```powershell
   mkdir C:\IR
   wevtutil epl Security C:\IR\security.evtx
   wevtutil epl System C:\IR\system.evtx
   ```
4. Parolları başqa, təmiz cihazdan dəyişin.
5. Təhlükəsizlik komandasına və ya mütəxəssisə xəbər verin.

## Tez-tez rastlaşılan problemlər

| Problem | Həll |
|---|---|
| "Run as administrator" xəbərdarlığı | PowerShell-i administrator kimi açın |
| Script icrası GPO ilə qadağandır | GPO `-ExecutionPolicy Bypass` parametrindən üstündür. Administratorunuza müraciət edin |
| "Security log yalniz ... tarixinden baslayir" | Köhnə hadisələrin üzərinə yazılıb. Gələcək üçün log ölçüsünü artırın |
| "... limiti doldu" | `-MaxEvents` dəyərini artırın və ya `-Days` dəyərini azaldın |
| Uzun müddət işləyir | `-Days` dəyərini azaldın |

## Məhdudiyyətlər

- Script antivirus və ya EDR sistemini əvəz etmir.
- Boş hesabat kompüterin təmiz olduğuna zəmanət vermir: log silinmiş və ya audit söndürülmüş ola bilər.
- Komanda yoxlaması sadə nümunələrə əsaslanır. Yanlış həyəcan və buraxılan hallar mümkündür.

## Məxfilik

Hesabatda istifadəçi adları, IP ünvanları və komanda sətirləri olur. Onu GitHub-a və ya açıq yerə yükləməyin. Script parolların geniş yayılmış yazılış formalarını `***` ilə gizlədir, amma hamısını tutmaya bilər.
