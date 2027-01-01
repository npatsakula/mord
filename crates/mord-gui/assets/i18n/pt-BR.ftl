# Mord — Português (pt-BR)

brand-subtitle = Carcereiro das Celas do Céu
sidebar-section = Ninho da Águia
nav-sky-cells = Celas do Céu
nav-warrants = Mandados
nav-cell-keys = Chaves de Rede
nav-dungeon-log = Registro
engine-kernel-enforcing = Modo Kernel Ativo
engine-bridge-enforcing = Ponte Ativa
language-label = Idioma

page-apps-title = Celas do Céu
page-profiles-title = Mandados Salvos
page-interfaces-title = Chaves de Rede e Interfaces
page-engine-title = Motor e Registro
apps-subtitle = { $running } isolados • { $configured } conexões prontas
profiles-subtitle = { $count } perfis salvos
interfaces-subtitle = { $configured } configuradas • { $unconfigured } não configuradas
btn-tray = Bandeja
btn-refresh = Atualizar
btn-cage-app = Isolar App

kpi-prisoners = Apps Isolados
kpi-keys-ready = Conexões Prontas
kpi-scoped-dns = DNS Isolado
kpi-enforcement = Modo de Isolamento
kpi-kernel-mode = Modo Kernel
kpi-bridge-mode = Modo Ponte
kpi-dns-sub = Interfaces com DNS configurado
kpi-total-tracked = { $count } monitorados no total
kpi-vpn-up = { $count } túneis VPN ativos
panel-managed-apps = Aplicativos Gerenciados e Regras Ativas
filter-apps-placeholder = Filtrar apps, conexões, proxies...
btn-clear-exited = Limpar Encerrados
empty-cells-title = As Celas do Céu estão vazias
empty-cells-body = Isole qualquer aplicativo vinculando-o a um túnel VPN, interface de rede ou proxy HTTP/SOCKS5.
btn-throw-in-cell = Isolar Aplicativo
col-app = Aplicativo
col-connection = Conexão / Proxy
col-traffic = Tráfego
col-dns = DNS
col-pid = PID
col-status = Status
col-uptime = Tempo
col-actions = Ações
status-running = Em execução
status-exited = Encerrado
status-sealed = Selado
status-running-sealed = Ativo (Selado)
btn-stop = Parar
btn-kill = Matar
btn-inspect = Inspecionar
btn-relaunch = Relançar
badge-docker = Docker
rules-badge = { $count ->
    [one] +1 regra
   *[other] +{ $count } regras
}
active-rules-count = { $count ->
    [one] 1 regra ativa
   *[other] { $count } regras ativas
}

seal-banner-title = Cela Selada — Rede Pausada
seal-banner-sub = Todo o tráfego (padrão, VPNs e Docker) está bloqueado e sockets ativos foram encerrados até você desselar.
btn-seal-network = Selar Rede
btn-unseal = Desselar
btn-live-edit = Editar Rotas ao Vivo
btn-edit-rules = Editar Regras
auto-seal-label = Selar rede automaticamente ao editar (zero vazamento)
live-edit-title = Troca Dinâmica de Rotas
badge-zero-restart = Sem Reiniciar
label-default-egress = Saída Padrão
tab-conn-vpn = Conexão / VPN
tab-proxy = Proxy
label-dns-policy = Política de DNS
tab-dns-auto = Auto
tab-dns-custom = Manual
tab-dns-system = Sistema
label-split-routes = Rotas Divididas, Docker Local e VPNs Corporativas
label-moon-door-short = Porta da Lua (Kill-Switch)
label-sever-sockets = Encerrar sockets ativos ao aplicar
desc-sever-sockets = Fecha conexões keep-alive para o app usar a nova rota imediatamente
btn-cancel = Cancelar
btn-apply-live = Aplicar Agora
btn-apply-unseal = Aplicar e Desselar
sec-process-runtime = Processo
sec-traffic = Tráfego e Conexões
sec-egress-dns = Vínculo de Rede e DNS
sec-launch-config = Configuração de Execução
sec-split-rules = Regras de Roteamento
stat-downloaded = ↓ Baixado
stat-uploaded = ↑ Enviado
stat-idle = Ocioso
stat-stopped = Parado
btn-save-warrant = Salvar Mandado
btn-warrant-saved = Mandado Salvo

preset-allow-docker = + Liberar Docker Local
preset-local-lan = + Rede Local (LAN)
route-priority-hint = De cima para baixo · primeira regra vence
route-empty-hint = Nenhuma regra extra — 100% do tráfego usa a conexão padrão. Use um atalho ou digite uma sub-rede/domínio abaixo.
route-smart-placeholder = ex: 172.17.0.0/16, *.corp.internal
route-label-placeholder = Rótulo opcional (ex: Docker API, Git Corp)
route-action-direct = Direto (Host)
route-action-conn = Conexão / VPN
route-action-proxy = Proxy HTTP / SOCKS5
route-action-block = Bloquear (Porta da Lua)
route-direct-hint = Ignorar VPN usando a tabela de rotas do host
route-block-hint = Bloquear destinos correspondentes sem exceção
btn-add-rule = Adicionar

launcher-title = Isolar Aplicativo em uma Cela
launcher-desc = Vincule um aplicativo ou comando a um túnel VPN, interface configurada ou proxy HTTP/SOCKS5.
step-1-app = 1. Aplicativo ou Comando
step-2-egress = 2. Conexão de Saída
tab-installed = Instalados
tab-custom-cmd = Comando
quick-docker-title = Permitir Acesso ao Docker Local
quick-docker-desc = Roteia pontes Docker (172.17/16, 172.18/15, 192.168.65/24) e *.docker.internal direto ao host
advanced-section-title = Avançado: Rotas Divididas, DNS e Início Selado
moon-door-title = Porta da Lua (Kill-Switch Estrito)
moon-door-desc = Se o túnel cair, bloqueia todo o tráfego para impedir vazamento por outra interface
start-sealed-title = Iniciar Selado (Rede pausada)
start-sealed-desc = Inicia o app offline até você terminar de ajustar as regras e desselar
optional-warrant-label = Opcional: Salvar como Mandado
optional-warrant-placeholder = Nome do mandado (ex: Navegador Trabalho)
btn-lock-in-cell = Trancar na Cela
search-conns-placeholder = Buscar conexões, VPN, IP...

empty-profiles-title = Nenhum mandado salvo
empty-profiles-body = Salve combinações de App + Conexão + Rotas para abrir com um clique.
btn-create-in-launcher = Criar Mandado
btn-launch = Abrir

sec-configured-conns = Conexões Configuradas
sec-configured-sub = Interfaces nomeadas e túneis VPN isolados prontos para uso
sec-detected-vpns = Clientes VPN Detectados
sec-unconfigured-ifaces = Interfaces de Sistema Não Configuradas
btn-import-conf = Adicionar Túnel VPN / SSH
btn-configure = Configurar
btn-connect = Conectar
btn-open = Abrir
route-default-label = Rota Padrão
search-ifaces-placeholder = Buscar interface, IP, DNS...

sec-engine-status = Status do Motor de Rede
sec-install-modes = Modos de Instalação e Isolamento
sec-event-log = Registro de Eventos do Motor
btn-recheck-engine = Verificar Novamente
