# DJENNER OS — Arhitectura de ansamblu (MASTER)

* Stare: **propus** (creat la începutul v0.4, 2026-12-13, pentru că documentul lipsea).
  Nu înlocuiește [ARCHITECTURE.md](ARCHITECTURE.md) și nici ADR-urile: le leagă într-o singură
  hartă și marchează ce e implementat. Obiectivele acceptate nu se schimbă aici.

## 1. Obiective acceptate (din ARCHITECTURE.md și ADR-0001…0012)
1. Sistem de operare **propriu** (nu Linux, nu Windows): kernel microkernel Rust, x86-64, UEFI.
2. **Capabilități** nefalsificabile; drepturile doar scad (ADR-0002).
3. **AI în spațiul utilizator**, fără privilegii asupra kernelului (ADR-0004).
4. **Mandate** aplicate de kernel; Mod Standard / Mod Autonom; domenii protejate; oprire de
   urgență independentă de AI (ADR-0007, 0008, 0009).
5. **CPU obligatoriu** pentru AI; GPU/NPU acceleratoare opționale, independente de producător.
6. **Totul funcționează offline**; internetul e opțional și controlat.
7. Explicații în română pentru fiecare decizie; nimic netestat declarat funcțional.
8. Apărare cibernetică în profunzime, kernelul rămâne autoritatea finală (ADR-0012, proiectat).
9. **Cloud AI hibrid** (ulterior): noduri adăugate / eliminate fără reproiectarea kernelului
   ([docs/architecture/HYBRID_AI_CLOUD.md](docs/architecture/HYBRID_AI_CLOUD.md)).

## 2. Straturi și stare

| Strat | Componente | Stare (la v0.4) |
|---|---|---|
| Boot | `djenner-boot` UEFI, ISO hibrid | implementat (v0.1) |
| Kernel | memorie, scheduler, întreruperi, IPC, capabilități, procese, mandate, PCI/MSI-X, syscall-uri de dispozitiv | implementat (v0.1–v0.3) |
| Drivere (inel 3) | virtio-net (`retea`), **virtio-blk (`stocare`)** | net: v0.3; blk: v0.4 — verificat în QEMU |
| Servicii de sistem | `log`, `monitor`, `retea`, **`stocare`** (DJFS + jurnal persistent), `ai` | v0.2–v0.4 — verificat în QEMU |
| AI Runtime | `ai` cu **abstracția de calcul** (ComputeBackend, InferenceProvider, AIRequest/AIResponse); CPU la distanță (HTTP) + nuclee CPU native fără model | v0.4 — verificat în QEMU; model nativ: neimplementat |
| Agenți | `agent_ai`, DACP, `agent_lucrator`, **memorie persistentă** | v0.4 — verificat (PER-01) |
| Securitate | mandate, capabilități, oprire de urgență; G1 reparat; CDE (ADR-0012) | CDE: proiectat (v0.5) |
| Cloud hibrid | NodeDescriptor, AgentPlacement, ResourceManager | v0.4: interfețe + registru local, verificat; distribuit: v0.6+ |
| GPU / NPU | doar interfața și raportarea „neimplementat” | neimplementat |

## 3. Harta ADR-urilor
| ADR | Subiect | Stare |
|---|---|---|
| 0001–0006 | fundația (Rust, microkernel, UEFI, AI în user space, Docker/QEMU, dashboard) | acceptate |
| 0007–0009 | mod autonom, mandate în kernel, aprobare umană | acceptate |
| 0010 | rețea în spațiul utilizator | acceptată |
| 0011 | serviciul AI, runtime de agent, DACP | acceptată |
| 0012 | Cyber Defense Engine | propusă (proiectare) |
| 0013 | stocarea: virtio-blk, DJFS, jurnal persistent | v0.4 |
| 0014 | memoria persistentă a agenților | v0.4 |
| 0015 | abstracția de calcul AI și cloudul hibrid | v0.4 |

## 4. Reguli permanente
* Kernelul nu conține modele, adrese de modele sau chei.
* Niciun serviciu sau agent nu primește drepturi peste mandatul său; delegarea doar reduce.
* Datele persistente ale unui agent sunt separate de ale altora; schimbul e explicit și jurnalizat.
* GPU/NPU se declară „disponibil” doar după implementare și test real.
* Constatările din docs/security/GAP_ANALYSIS.md rămân deschise până la rezolvare verificată.
