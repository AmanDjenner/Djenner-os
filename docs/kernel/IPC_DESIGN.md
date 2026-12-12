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

## Extensii v0.2
* Mesajele poartă până la 4 capabilități, **mutate** din emitent sub lacătul canalului. Dacă
  trimiterea eșuează, ele rămân la emitent cu aceleași handle-uri.
* `ChannelCall`: kernelul creează o pereche de răspuns. Capătul serverului (doar `SEND`) pleacă
  ultimul în mesaj, cu indicatorul `CALL`; apelantul așteaptă pe celălalt capăt.
* La dispariția ultimei referințe a unui capăt, capabilitățile din mesajele rămase neprimite
  sunt eliberate (recursiv), iar capătul opus vede `ChannelClosed`.
* Între procese izolate: ~50 µs per apel RPC în QEMU TCG (IPC-03, fără KVM).
