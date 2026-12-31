Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!define APP "Tuboshu"
!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Tuboshu"
!ifndef SUFFIX
!define SUFFIX ""
!endif
!define SRC "..\dist\v${VERSION}\Tuboshu-${VERSION}${SUFFIX}-win-x64"
Name "Tuboshu ${VERSION}"
OutFile "..\dist\v${VERSION}\Tuboshu-${VERSION}${SUFFIX}-setup-x64.exe"
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES64\Tuboshu"
SetCompressor /SOLID lzma
!define MUI_ICON "..\src-tauri\icons\icon.ico"
!define MUI_UNICON "..\src-tauri\icons\icon.ico"
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${SRC}\licenses\LICENSE"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Tuboshu"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "Tuboshu Windows x64"
VIAddVersionKey "LegalCopyright" "Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "需要 64 位 Windows。"
    Abort
  ${EndIf}
  SetRegView 64
  StrCpy $INSTDIR "$PROGRAMFILES64\Tuboshu"
FunctionEnd

Section "Tuboshu"
  SetShellVarContext all
  SetOutPath "$INSTDIR"
  File "${SRC}\Tuboshu.exe"
  File "${SRC}\WebView2Loader.dll"
  File "${SRC}\README.md"
!ifdef WITH_SING_BOX
  File "${SRC}\sing-box.exe"
  File "${SRC}\libcronet.dll"
!endif
  SetOutPath "$INSTDIR\licenses"
  File "${SRC}\licenses\LICENSE"
  File "${SRC}\licenses\NOTICE"
  File "${SRC}\licenses\DEFAULT-RULES-NOTICE.txt"
!ifdef WITH_SING_BOX
  File "${SRC}\licenses\sing-box-LICENSE"
!endif
  File "${SRC}\licenses\THIRD-PARTY-LICENSES.txt"
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Tuboshu.lnk" "$INSTDIR\Tuboshu.exe"
  WriteRegStr HKLM "${UNKEY}" "DisplayName" "Tuboshu"
  WriteRegStr HKLM "${UNKEY}" "DisplayIcon" "$INSTDIR\Tuboshu.exe"
  WriteRegStr HKLM "${UNKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "${UNKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNKEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all
  StrCpy $INSTDIR "$PROGRAMFILES64\Tuboshu"
  Delete "$INSTDIR\Tuboshu.exe"
  Delete "$INSTDIR\Tuboshu.previous"
  Delete "$INSTDIR\WebView2Loader.dll"
  Delete "$INSTDIR\README.md"
!ifdef WITH_SING_BOX
  Delete "$INSTDIR\sing-box.exe"
  Delete "$INSTDIR\libcronet.dll"
  Delete "$INSTDIR\licenses\sing-box-LICENSE"
!endif
  Delete "$INSTDIR\licenses\LICENSE"
  Delete "$INSTDIR\licenses\NOTICE"
  Delete "$INSTDIR\licenses\DEFAULT-RULES-NOTICE.txt"
  Delete "$INSTDIR\licenses\THIRD-PARTY-LICENSES.txt"
  RMDir "$INSTDIR\licenses"
  Delete "$SMPROGRAMS\Tuboshu.lnk"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNKEY}"
SectionEnd
