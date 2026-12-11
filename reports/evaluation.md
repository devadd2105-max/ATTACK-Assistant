# ATT&CK Assistant evaluation

Searching 706 Enterprise techniques and sub-techniques (ATT&CK data dated 2026-11-04).
The method was chosen on 12 dev questions. The 30 test questions were run once, after that choice was fixed.

**Strict** counts only the exact technique or sub-technique. **Lenient** also counts the right parent technique (for example T1566 when T1566.002 was expected).

| Method | Strict top 1 | Strict top 3 | Strict top 5 | Lenient top 1 | Lenient top 3 | Lenient top 5 |
|---|---|---|---|---|---|---|
| Hybrid with word bridge (default) | 11/30 | 20/30 | 23/30 | 18/30 | 24/30 | 26/30 |
| BM25 only, no bridge | 12/30 | 20/30 | 23/30 | 17/30 | 26/30 | 26/30 |
| TF-IDF only, no bridge | 9/30 | 17/30 | 23/30 | 14/30 | 22/30 | 26/30 |

## Every test question (default method)

| Question | Expected | Top 5 | Found |
|---|---|---|---|
| attackers email a fake invoice with a harmful Word document attached | T1566.001 | T1566.001, T1027.013, T1221, T1598.002, T1036.010 | rank 1 |
| a message with a link to a fake login page that steals your password | T1566.002 | T1608.005, T1056.003, T1598.003, T1558.004, T1557.004 | missed |
| trying thousands of passwords against one account until one works | T1110.001 | T1110.003, T1556.002, T1110, T1556.001, T1201 | rank 1 |
| trying one common password like Summer2024 against every account in the company | T1110.003 | T1201, T1556.002, T1110.003, T1110, T1555 | rank 3 |
| using a stolen employee username and password to sign in like a normal user | T1078 | T1550.002, T1550, T1110.004, T1078.001, T1589.003 | rank 4 |
| reading passwords out of the memory of the Windows login process with Mimikatz | T1003.001 | T1555.003, T1555.002, T1555.001, T1003.001, T1003.006 | rank 4 |
| running malicious commands through PowerShell | T1059.001 | T1059.009, T1564.011, T1059.001, T1197, T1689 | rank 1 |
| adding a program to the registry so it starts every time the user logs in | T1547.001 | T1547.014, T1547.001, T1546.013, T1137.002, T1574.012 | rank 1 |
| creating a scheduled task so malware runs every hour | T1053.005 | T1053.007, T1053.002, T1053, T1053.003, T1053.005 | rank 1 |
| remotely controlling another computer over remote desktop with stolen logins | T1021.001 | T1219.002, T1021.005, T1021.001, T1219, T1563.002 | rank 2 |
| scanning the network to find which computers have open ports | T1046 | T1039, T1595.002, T1205, T1205.001, T1025 | missed |
| downloading extra hacking tools onto a hacked machine with certutil | T1105 | T1105, T1657, T1055.011, T1564.008, T1560.001 | rank 1 |
| encrypting all the files on a company's servers and demanding payment to unlock them | T1486 | T1657, T1486, T1555.005, T1555.002, T1187 | rank 2 |
| deleting the Windows event logs to hide what happened | T1685.005 | T1685.005, T1070.003, T1685.001, T1685.006, T1070.007 | rank 1 |
| hiding stolen data inside DNS queries | T1071.004, T1048.003, T1048 | T1596.001, T1590.002, T1071.004, T1027.006, T1027.017 | rank 3 |
| sending the stolen files out to a cloud storage site like Dropbox | T1567.002 | T1567.002, T1585.003, T1567.003, T1586.003, T1530 | rank 1 |
| malware that checks in with its control server every few minutes over HTTPS | T1071.001, T1573, T1029 | T1071.001, T1048, T1567.004, T1048.001, T1568.002 | rank 1 |
| putting code into another running program so it hides inside it | T1055 | T1564.006, T1564.007, T1055.005, T1564.013, T1140 | rank 3 |
| packing or encrypting malware so antivirus cannot read it | T1027.002, T1027 | T1027.002, T1027.014, T1027.013, T1573.002, T1027.011 | rank 1 |
| recording every key the user types | T1056.001 | T1137.002, T1564.004, T1590.002, T1564.002, T1546.009 | missed |
| taking pictures of the user's screen | T1113 | T1113, T1564.002, T1125, T1021.005, T1546.008 | rank 1 |
| exploiting a bug in a public website to get into the network | T1190 | T1587.004, T1588.005, T1190, T1588.006, T1595.002 | rank 3 |
| tricking an employee into running a file they downloaded | T1204.002 | T1589.003, T1553.001, T1197, T1027.012, T1027.006 | missed |
| copying the Active Directory database to get every password hash | T1003.003 | T1003.003, T1110.002, T1558.001, T1003.005, T1556.007 | rank 1 |
| stealing session cookies from the browser to skip multi-factor sign-in | T1539, T1550.004 | T1539, T1550.004, T1606.001, T1606, T1185 | rank 1 |
| sending a user so many sign-in approval requests on their phone that they finally accept | T1621 | T1621, T1566.004, T1496.003, T1548.005, T1684 | rank 1 |
| turning off the antivirus or other security tools | T1685 | T1685.001, T1686, T1687, T1685, T1690 | rank 1 |
| listing all the user accounts in the domain | T1087.002 | T1087.004, T1087.002, T1087.003, T1087.001, T1136.002 | rank 1 |
| leaving an infected USB stick around so it spreads to computers | T1091 | T1091, T1052.001, T1025, T1561.002, T1653 | rank 1 |
| hijacking a software update so customers install malware | T1195.002 | T1195, T1195.002, T1213.004, T1176.001, T1535 | rank 1 |

## The questions from the first Colab test

The Colab test used embeddings (all-MiniLM-L6-v2) over 10 hand-written techniques. Here the same questions search all 706, by keywords only.

Lenient top 5: **2 of 5**

| Question | Expected | Top 5 |
|---|---|---|
| how do attackers trick users into giving credentials or clicking links? | T1566, T1566.001, T1566.002 | T1566.002, T1204.001, T1598.003, T1566.004, T1608.005 |
| tools hackers use to execute code on compromised systems | T1059, T1059.001 | T1068, T1137.006, T1137.003, T1219.001, T1137.004 |
| how do attackers use legitimate accounts to stay hidden? | T1078, T1078.002 | T1564.002, T1608.007, T1080, T1564.001, T1036.010 |
| how attackers move between computers in a network | T1021, T1021.001 | T1570, T1210, T1021.002, T1072, T1090.001 |
| ways intruders hop from one machine to another | T1021, T1021.001 | T1570, T1074.002, T1090.003, T1563.001, T1210 |

## Questions that are not about attacks

With a cut-off of 0.08 (set on the dev questions), **5 of 5** off-topic questions were answered with "not in ATT&CK", and **1 of 30** real test questions were wrongly turned away: 'downloading extra hacking tools onto a hacked machine with certutil'.
