# Proiectarea planificatorului

## v0.1
* Un singur CPU (BSP). Preemptiv, **round-robin**, cuantă de 10 ms (timer Local APIC la 100 Hz).
* Stări: `Ready`, `Running`, `Blocked(motiv)`, `Exited`.
* Comutarea de context în asm (`naked`): salvează registrele callee-saved și `rsp`, schimbă CR3
  dacă diferă spațiul de adrese.
* Un task inactiv (`idle`) execută `hlt` când nu există altceva de rulat.

## Evoluție
| Versiune | Funcție |
|---|---|
| v0.2 | Priorități fixe (sistem > servicii > agenți > fundal) |
| v0.3 | SMP: o coadă per CPU + work stealing |
| v0.4 | Clase de planificare pentru AI: `latency` (răspunsuri interactive) și `throughput` (inferență în lot), cu cote de CPU per agent, impuse prin capabilitatea `Task` |

Principiu: planificatorul din kernel aplică **mecanismul** (cote, priorități). **Politica**
(ce agent primește cât) o decide Orchestratorul AI, prin interfețe controlate și auditate.

## Teste: SCH-01, INT-01.
