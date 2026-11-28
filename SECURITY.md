# Sicurezza e utilizzo autorizzato

CASM SOAR è un progetto universitario di ricerca e sperimentazione sulla sicurezza delle reti, progettato per una macchina virtuale dedicata e una rete Docker **isolata**. Gli scenari di `threat_simulator.py` simulano host aggiuntivi, listener, modifiche HTTP e altri eventi controllati, con finalità esclusivamente didattiche e di verifica del monitoraggio.

**Non eseguire gli script su sistemi di produzione, reti pubbliche o infrastrutture di terzi senza esplicita autorizzazione.** Alcuni servizi del laboratorio hanno configurazioni deliberatamente permissive (per esempio Redis con `--protected-mode no`), inadatte a un ambiente esposto o condiviso.

Il progetto non fornisce garanzie di protezione o risposta a incidenti reali. La configurazione Docker e i playbook richiedono un ambiente separato e verifiche prima dell'utilizzo.

## Segnalare un problema

Per segnalare una vulnerabilità o un rischio nel codice, utilizza preferibilmente la funzione **Private vulnerability reporting** di GitHub, se abilitata nel repository. In alternativa, apri una issue senza includere credenziali, dati sensibili o dettagli che ne facilitino lo sfruttamento prima di una correzione.

Le segnalazioni riguardanti l'uso legittimo o le limitazioni del laboratorio possono essere discusse nelle issue pubbliche del repository.
