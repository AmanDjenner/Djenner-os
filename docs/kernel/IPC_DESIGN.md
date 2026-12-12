# Proiectarea IPC

Formatul binar este definit și testat în `core/abi/src/ipc.rs`. Aici e descris comportamentul.

## Canale
* `ChannelCreate` creează două capete. Fiecare capăt este o capabilitate `Channel`.
* Coadă per capăt cu capacitate fixă (implicit 64 de mesaje): fără alocări nelimitate și cu
  presiune inversă (backpressure) naturală.
* Mesaj: antet de 16 B + payload ≤ 4080 B + ≤ 4 capabilități transferate.

## Semantică
| Operație | Comportament |
|---|---|
| `ChannelSend` | Copiază mesajul în coada destinatarului; blochează dacă e plină (sau `WouldBlock`) |
| `ChannelRecv` | Scoate un mesaj; blochează dacă e goală (sau `WouldBlock`) |
| `ChannelCall` | Send + Recv atomic; destinatarul primește un capăt de răspuns de unică folosință. Optimizare: comutare directă la server, fără trecerea prin coada scheduler-ului |
| Închiderea unui capăt | Celălalt capăt primește `ChannelClosed` la următoarea operație |

## Transferul capabilităților
Capabilitățile atașate trebuie să aibă `GRANT` și sunt **mutate** atomic odată cu mesajul.
Dacă livrarea eșuează, rămân la emitent.

## Date mari
Pentru payload-uri mari (tensori, fișiere) se transferă o capabilitate `Memory`, nu se copiază
datele. Așa ajungem la zero-copy între AI Runtime și clienți.

## Teste: IPC-01 (debit, mesaje/s), IPC-02 (drepturi).
