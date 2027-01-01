; Installs CyberChef SOC for the current user, with one double-click and no administrator rights.
; build.sh passes APP (the folder with the files), ICON, VERSION and OUTPUT.

Unicode true
Name "CyberChef SOC"
OutFile "${OUTPUT}"
Icon "${ICON}"
UninstallIcon "${ICON}"
RequestExecutionLevel user
SetCompressor /SOLID lzma
InstallDir "$LOCALAPPDATA\Programs\CyberChef SOC"
ShowInstDetails nevershow
AutoCloseWindow true
BrandingText "CyberChef SOC ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "CyberChef SOC"
VIAddVersionKey "FileDescription" "CyberChef SOC installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "CyberChef is Crown Copyright, Apache License 2.0"

!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\CyberChefSOC"

Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Section
    ; There is no page to choose a folder, but /D= can name one. Never empty a folder that is not ours
    IfFileExists "$INSTDIR\*.*" 0 install
    IfFileExists "$INSTDIR\.cyberchef-soc" replace
    MessageBox MB_ICONSTOP "$INSTDIR already exists and was not made by this installer. Move it away and try again." /SD IDOK
    SetErrorLevel 2
    Quit
replace:
    RMDir /r "$INSTDIR"
install:
    ClearErrors
    SetOutPath "$INSTDIR"
    File /r "${APP}\*.*"
    File "/oname=cyberchef.ico" "${ICON}"
    WriteUninstaller "$INSTDIR\Uninstall.exe"
    IfErrors 0 shortcuts
    MessageBox MB_ICONSTOP "Some files could not be written. Is the disk full?" /SD IDOK
    SetErrorLevel 2
    Quit
shortcuts:
    CreateShortcut "$SMPROGRAMS\CyberChef SOC.lnk" "$INSTDIR\index.html" "" "$INSTDIR\cyberchef.ico"
    CreateShortcut "$DESKTOP\CyberChef SOC.lnk" "$INSTDIR\index.html" "" "$INSTDIR\cyberchef.ico"

    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "CyberChef SOC"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\cyberchef.ico"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
    WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
    WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1

    IfSilent done
    ExecShell "open" "$INSTDIR\index.html"
done:
SectionEnd

Section "Uninstall"
    IfFileExists "$INSTDIR\.cyberchef-soc" +3
    MessageBox MB_ICONSTOP "$INSTDIR is not an installation of CyberChef SOC." /SD IDOK
    Quit
    Delete "$SMPROGRAMS\CyberChef SOC.lnk"
    Delete "$DESKTOP\CyberChef SOC.lnk"
    DeleteRegKey HKCU "${UNINSTALL_KEY}"
    SetOutPath "$TEMP"
    RMDir /r "$INSTDIR"
SectionEnd
