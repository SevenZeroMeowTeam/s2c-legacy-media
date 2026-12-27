use std::fs;
use std::path::Path;


#[derive(Debug, Clone)]
pub struct Options {
    pub language: String,
    pub user_locale: String,
    pub timezone: String,
    pub image_index: u32,
    pub accept_eula: bool,
    /// Left unset on purpose by default: ProtectYourPC=3 turns location off machine-wide
    /// and can leave the Wi-Fi list empty.
    pub protect_your_pc: Option<u8>,
    pub hide_oobe_pages: bool,
    pub auto_logon: Option<AutoLogon>,
    pub no_network_updates: bool,
}

#[derive(Debug, Clone)]
pub struct AutoLogon {
    pub user: String,
    pub password: Option<String>,
    pub count: u32,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            language: "zh-CN".into(),
            user_locale: "zh-CN".into(),
            timezone: "China Standard Time".into(),
            image_index: 1,
            accept_eula: true,
            protect_your_pc: None,
            hide_oobe_pages: true,
            auto_logon: None,
            no_network_updates: true,
        }
    }
}

/// XML text-node escaping. `--timezone`, `--user` and `--password` are pasted straight into element
/// bodies, so `&` and `<` have to go or the document stops being XML and Setup ignores the whole file.
fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Answer file for the Setup screens. Deliberately contains no disk or partition
/// modification block, so the installer still asks which disk to use.
pub fn autounattend(o: &Options) -> String {
    let arch = "x64";
    let mut s = String::new();
    s.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    s.push_str("<unattend xmlns=\"urn:schemas-microsoft-com:unattend\">\n");
    s.push_str("  <settings pass=\"windowsPE\">\n");
    s.push_str("    <component name=\"Microsoft-Windows-International-Core-WinPE\" processorArchitecture=\"x86\" publicConfigScope=\"True\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n");
    s.push_str(&format!("      <SetupLanguage>{}</SetupLanguage>\n", esc(&o.language)));
    s.push_str(&format!("      <UserLocale>{}</UserLocale>\n", esc(&o.user_locale)));
    s.push_str("      <WillShowUI>OnError</WillShowUI>\n");
    s.push_str("    </component>\n");
    s.push_str("    <component name=\"Microsoft-Windows-Setup\" processorArchitecture=\""
        .to_string()
        .as_str());
    s.push_str(arch);
    s.push_str("\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n");
    s.push_str("      <ImageInstall>\n");
    s.push_str("        <OSImage>\n");
    s.push_str("          <InstallFrom>\n");
    s.push_str("            <MetaData wcm:action=\"add\">\n");
    s.push_str("              <Key>/IMAGE/index</Key>\n");
    s.push_str(&format!("              <Value>{}</Value>\n", o.image_index));
    s.push_str("            </MetaData>\n");
    s.push_str("          </InstallFrom>\n");
    s.push_str("          <WillShowUI>OnError</WillShowUI>\n");
    s.push_str("        </OSImage>\n");
    s.push_str("      </ImageInstall>\n");
    s.push_str("      <UserData>\n");
    s.push_str(&format!(
        "        <AcceptEula>{}</AcceptEula>\n",
        if o.accept_eula { "true" } else { "false" }
    ));
    s.push_str("      </UserData>\n");
    if o.no_network_updates {
        s.push_str("      <WindowsUpdate>\n");
        s.push_str("        <SearchOrder>Default</SearchOrder>\n");
        s.push_str("      </WindowsUpdate>\n");
    }
    s.push_str("    </component>\n");
    s.push_str("  </settings>\n");
    s.push_str("</unattend>\n");
    s
}

/// Answer file for the first boot inside the image. Placed at
/// C:\Windows\System32\Sysprep\unattend.xml by the `unattend` command.
/// Returns the document together with the security warnings it deserves.
pub fn unattend(o: &Options) -> (String, Vec<String>) {
    let mut warnings = Vec::new();
    let mut s = String::new();
    s.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    s.push_str("<unattend xmlns=\"urn:schemas-microsoft-com:unattend\">\n");
    s.push_str("  <settings pass=\"specialize\">\n");
    s.push_str("    <component name=\"Microsoft-Windows-Shell-Setup\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n");
    s.push_str(&format!("      <TimeZone>{}</TimeZone>\n", esc(&o.timezone)));
    s.push_str("    </component>\n");
    s.push_str("    <component name=\"Microsoft-Windows-International-Core\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n");
    s.push_str(&format!("      <InputLocale>{}</InputLocale>\n", esc(&o.user_locale)));
    s.push_str(&format!("      <SystemLocale>{}</SystemLocale>\n", esc(&o.language)));
    s.push_str(&format!("      <UserLocale>{}</UserLocale>\n", esc(&o.user_locale)));
    s.push_str("    </component>\n");
    s.push_str("  </settings>\n");
    s.push_str("  <settings pass=\"oobesystem\">\n");
    s.push_str("    <component name=\"Microsoft-Windows-Shell-Setup\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n");
    if o.hide_oobe_pages {
        s.push_str("      <HideOnlineAccountScreens>true</HideOnlineAccountScreens>\n");
        s.push_str("      <HideWirelessSetupInOOBE>false</HideWirelessSetupInOOBE>\n");
    }
    if let Some(al) = &o.auto_logon {
        s.push_str("      <AutoLogon>\n");
        s.push_str("        <Enabled>true</Enabled>\n");
        s.push_str(&format!("        <Username>{}</Username>\n", esc(&al.user)));
        match &al.password {
            Some(p) => s.push_str(&format!(
                "        <Password><Value>{}</Value><PlainText>false</PlainText></Password>\n",
                esc(p)
            )),
            None => {
                s.push_str("        <Password><Value></Value><PlainText>true</PlainText></Password>\n");
                warnings.push(
                    "auto-logon with a blank password: anyone with the machine gets the desktop"
                        .to_string(),
                );
            }
        }
        s.push_str(&format!("        <LogonCount>{}</LogonCount>\n", al.count));
        s.push_str("      </AutoLogon>\n");
    }
    if let Some(p) = o.protect_your_pc {
        s.push_str("      <OOBE>\n");
        s.push_str(&format!("        <ProtectYourPC>{p}</ProtectYourPC>\n"));
        s.push_str("      </OOBE>\n");
        if p == 3 {
            warnings.push("ProtectYourPC=3 disables location machine-wide; Wi-Fi lists may stay empty".to_string());
        }
    }
    s.push_str("    </component>\n");
    s.push_str("  </settings>\n");
    s.push_str("</unattend>\n");
    (s, warnings)
}

/// Writes both answer files plus a notes file, so the security trade-offs are
/// recorded next to the XML instead of only in chat.
pub fn write_pair(dir: &Path, o: &Options) -> std::io::Result<(usize, Vec<String>)> {
    fs::create_dir_all(dir)?;
    fs::write(dir.join("autounattend.xml"), autounattend(o))?;
    let (text, warnings) = unattend(o);
    fs::write(dir.join("unattend.xml"), &text)?;
    let notes = format!(
        "winject generated answer files\nlanguage: {}\ntimezone: {}\nauto-logon: {}\nProtectYourPC: {}\nwarnings:\n{}\n",
        o.language,
        o.timezone,
        match &o.auto_logon {
            Some(a) => a.user.clone(),
            None => "off".into(),
        },
        o.protect_your_pc
            .map(|v| v.to_string())
            .unwrap_or_else(|| "not set (recommended)".into()),
        if warnings.is_empty() {
            "  none".to_string()
        } else {
            warnings
                .iter()
                .map(|w| format!("  - {w}"))
                .collect::<Vec<_>>()
                .join("\n")
        }
    );
    fs::write(dir.join("unattend-notes.txt"), notes)?;
    Ok((2, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> Options {
        Options::default()
    }

    #[test]
    fn the_answer_file_never_touches_a_disk() {
        // The whole point of this autounattend.xml is that Setup still asks which volume to use on a
        // board with an odd SATA topology; a partition block would silently wipe the wrong one.
        let text = autounattend(&opts());
        for forbidden in ["<DiskConfiguration>", "<InstallTo>", "<ModifyPaths>", "RunSynchronous",
                          "<WillWipeDisk>", "<ImageInstall><OSImage><InstallFrom>"] {
            assert!(!text.contains(forbidden), "autounattend contains {forbidden}");
        }
        assert!(text.contains("<WillShowUI>OnError</WillShowUI>"), "{text}");
        assert!(text.contains("<Key>/IMAGE/index</Key>"), "{text}");
        assert!(text.contains("<SetupLanguage>zh-CN</SetupLanguage>"), "{text}");
        assert!(text.contains("<AcceptEula>true</AcceptEula>"), "{text}");
    }

    #[test]
    fn the_selected_image_index_reaches_the_windows_pe_pass() {
        let mut o = opts();
        o.image_index = 6;
        o.language = "en-US".into();
        let text = autounattend(&o);
        assert!(text.contains("<Value>6</Value>"), "{text}");
        assert!(text.contains("<SetupLanguage>en-US</SetupLanguage>"), "{text}");
    }

    #[test]
    fn the_default_stays_out_of_privacy_decisions_and_leaves_the_wifi_list_up() {
        let (text, warnings) = unattend(&opts());
        assert!(!text.contains("<ProtectYourPC>"), "default set ProtectYourPC");
        assert!(text.contains("<HideWirelessSetupInOOBE>false</HideWirelessSetupInOOBE>"), "{text}");
        assert!(!text.contains("<AutoLogon>"), "default enabled auto-logon");
        assert!(text.contains("<TimeZone>China Standard Time</TimeZone>"), "{text}");
        assert!(warnings.is_empty(), "default warned: {warnings:?}");
    }

    #[test]
    fn the_risky_options_say_so_instead_of_failing_quietly() {
        let mut o = opts();
        o.auto_logon = Some(AutoLogon { user: "Owner".into(), password: None, count: 2 });
        let (text, warnings) = unattend(&o);
        assert!(text.contains("<Username>Owner</Username>"), "{text}");
        assert!(text.contains("<LogonCount>2</LogonCount>"), "{text}");
        assert!(text.contains("<PlainText>true</PlainText>"), "{text}");
        assert!(warnings.iter().any(|w| w.contains("blank password")), "{warnings:?}");

        let mut o = opts();
        o.protect_your_pc = Some(3);
        let (text, warnings) = unattend(&o);
        assert!(text.contains("<ProtectYourPC>3</ProtectYourPC>"), "{text}");
        assert!(warnings.iter().any(|w| w.contains("location")), "{warnings:?}");

        let mut o = opts();
        o.protect_your_pc = Some(1);
        let (_text, warnings) = unattend(&o);
        assert!(warnings.is_empty(), "ProtectYourPC=1 warned: {warnings:?}");
    }

    #[test]
    fn a_value_with_xml_punctuation_cannot_open_a_element() {
        // --timezone, --user and --password come off a command line. If they are pasted raw, the answer
        // file stops being XML and Setup drops the whole file back to interactive.
        let mut o = opts();
        o.timezone = "West Africa Standard Time & <Notes>".into();
        o.auto_logon = Some(AutoLogon {
            user: "a\"b".into(),
            password: Some("p&<ss>".into()),
            count: 1,
        });
        let (text, _w) = unattend(&o);
        assert!(text.contains("West Africa Standard Time &amp; &lt;Notes&gt;"), "{text}");
        assert!(text.contains("<Value>p&amp;&lt;ss&gt;</Value>"), "{text}");
        assert!(text.contains("<Username>a&quot;b</Username>"), "{text}");
        assert_eq!(text.matches('<').count(), text.matches('>').count(), "unbalanced markup");
        // The JSON report path must be untouched by the XML-only escaping.
        assert_eq!(crate::util::json_escape(r"C:\a&b<c>"), r"C:\\a&b<c>");
    }
}
