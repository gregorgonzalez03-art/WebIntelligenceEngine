Unicode true
!include "LogicLib.nsh"
!include "x64.nsh"
!include "MUI2.nsh"
!define WIE_REG "Software\Microsoft\Windows\CurrentVersion\Uninstall\WIE Desktop"
Name "WIE Desktop @VERSION@"
OutFile "@OUTPUT@"
InstallDir "$LOCALAPPDATA\Programs\WIE Desktop"
InstallDirRegKey HKCU "${WIE_REG}" "InstallLocation"
RequestExecutionLevel user
SetCompressor /SOLID zlib
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Spanish"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "WIE Desktop requiere Windows x64."
    Abort
  ${EndIf}
FunctionEnd

Section "WIE Desktop"
  SetShellVarContext current
@INSTALL@
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\Uninstall WIE.exe"
  CreateShortCut "$SMPROGRAMS\WIE Desktop.lnk" "$INSTDIR\WIE Desktop.exe"
  WriteRegStr HKCU "${WIE_REG}" "DisplayName" "WIE Desktop"
  WriteRegStr HKCU "${WIE_REG}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${WIE_REG}" "UninstallString" '$\"$INSTDIR\Uninstall WIE.exe$\"'
  WriteRegDWORD HKCU "${WIE_REG}" "NoModify" 1
  WriteRegDWORD HKCU "${WIE_REG}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext current
@UNINSTALL@
  Delete "$INSTDIR\Uninstall WIE.exe"
  Delete "$SMPROGRAMS\WIE Desktop.lnk"
  DeleteRegKey HKCU "${WIE_REG}"
  RMDir "$INSTDIR"
SectionEnd
