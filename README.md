# installer_monitor
Monitor for new installations and temporary directories

# Modo básico 
.\TempCreationMonitor.ps1

# Com Sysmon 
.\TempCreationMonitor.ps1 -UseSysmon

# Apanhar tudo 
.\TempCreationMonitor.ps1 -IncludeChanged -UseSysmon -MinFileSizeBytes 1024
