auditpol /restore /file:"baselines\auditpol.csv"
netsh advfirewall import "baselines\firewall.wfw"
secedit /configure /db C:\Windows\Security\Database\secedit.sdb /cfg "baselines\local_security.inf" /overwrite
