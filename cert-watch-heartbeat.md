# Certificaat-expiry-heartbeat

Deze regel bewijst dat de bewaking zelf leeft -- verandert deze meer dan twee dagen niet, is de bewaking zelf het probleem (zie blok 2026-08-07/S10.5).

Laatste meting: **2026-12-26T13:16:45.679157+00:00**

| Endpoint | Poort | Protocol | Dagen tot verval | Serienummer | Status |
|---|---|---|---|---|---|
| frankvos.nl | 443 | https | 68 | 06F065718A176BA7F73B44F5FA3020577EF6 | ok |
| webmail.frankvos.nl | 443 | https | 68 | 06F065718A176BA7F73B44F5FA3020577EF6 | ok |
| mail.frankvos.nl | 443 | https | 68 | 06F065718A176BA7F73B44F5FA3020577EF6 | ok |
| hub.frankvos.nl | 443 | https | 69 | 05C35BBE8A4D1B63AE121DFCD2553B959A9C | ok |
| mcp.frankvos.nl | 443 | https | 65 | 0559596025CE9DC069EEF146B7DCC8CC2FCB | ok |
| ops.uptimepilot.nl | 443 | https | — | — | MEETFOUT: geen certificaat ontvangen (exit=1): Connecting to 83.98.177.75
40B7066E8F7F0000:error:0A000458:SSL routines:ssl3_read_bytes:tlsv1 unrecognized name:../ssl/record/rec_layer_s3.c:918:SSL alert number 112 |
| ops2.uptimepilot.nl | 443 | https | — | — | MEETFOUT: geen certificaat ontvangen (exit=1): Connecting to 83.98.177.75
40F762D0887F0000:error:0A000458:SSL routines:ssl3_read_bytes:tlsv1 unrecognized name:../ssl/record/rec_layer_s3.c:918:SSL alert number 112 |
| uptimepilot.nl | 443 | https | 87 | 0650BE6B54D0B6598891AC3A9649D5D050C7 | ok |
| mail.frankvos.nl | 993 | imaps | 68 | 06F065718A176BA7F73B44F5FA3020577EF6 | ok |
| smtp.frankvos.nl | 587 | smtp-starttls | 68 | 06F065718A176BA7F73B44F5FA3020577EF6 | ok |
| pop.frankvos.nl | 995 | pop3s | 68 | 06F065718A176BA7F73B44F5FA3020577EF6 | ok |
| mail.uptimepilot.nl | 993 | imaps | — | — | MEETFOUT: timeout tijdens TLS-handshake |
| smtp.uptimepilot.nl | 587 | smtp-starttls | — | — | MEETFOUT: timeout tijdens TLS-handshake |
| pop.uptimepilot.nl | 995 | pop3s | — | — | MEETFOUT: timeout tijdens TLS-handshake |
