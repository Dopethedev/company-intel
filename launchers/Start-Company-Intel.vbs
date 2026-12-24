' Silent Windows double-click launcher for Company Intel (no terminal window).
' Click "Quit" in the browser top-right bar to stop the local server safely.
Option Explicit

Dim fso, shell, scriptDir, binPath, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)

binPath = scriptDir & "\intel.exe"
If Not fso.FileExists(binPath) Then
  binPath = scriptDir & "\..\target\release\intel.exe"
End If
If Not fso.FileExists(binPath) Then
  binPath = "intel.exe"
End If

cmd = """" & binPath & """ ui --open"
' Window style 0 = hidden (zero console window); False = do not wait
shell.Run cmd, 0, False
