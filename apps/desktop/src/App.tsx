import { BluetoothGuardPanel } from "./components/BluetoothGuardPanel";
import { EmShieldPanel } from "./components/EmShieldPanel";
import { SecurityStatePanel } from "./components/SecurityStatePanel";
import { TelemetryHeader } from "./components/TelemetryHeader";
import { TrafficMorphPanel } from "./components/TrafficMorphPanel";
import { WatchlistPanel } from "./components/WatchlistPanel";
import { WifiControlPanel } from "./components/WifiControlPanel";
import { useDaemon } from "./hooks/useDaemon";

export function App() {
  const {
    meta,
    snapshot,
    connected,
    mode,
    alerts,
    error,
    refresh,
    dismissAlert,
    setSecurityMode,
    updateWifiConfig,
    updateEmConfig,
    updateTrafficConfig,
    importVpsWireGuardConfig,
    updateBluetoothConfig,
    triggerBluetoothPairing,
    updateWatchlist,
  } = useDaemon();

  const { config, telemetry, capabilities } = snapshot;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-5 md:p-6 flex flex-col gap-5 max-w-7xl mx-auto">
      <TelemetryHeader
        telemetry={telemetry}
        meta={meta}
        connected={connected}
        mode={mode}
        alerts={alerts}
        error={error}
        onDismissAlert={dismissAlert}
        onRefresh={() => void refresh()}
      />

      <SecurityStatePanel
        securityMode={config.security_mode}
        activeLevel={telemetry.active_level}
        focusedWindow={telemetry.focused_window}
        onChangeMode={(nextMode) => void setSecurityMode(nextMode)}
      />

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <EmShieldPanel
          config={config.em_shield}
          status={telemetry.em_shield}
          onUpdate={(em) => void updateEmConfig(em)}
        />
        <WifiControlPanel
          config={config.wifi}
          onUpdate={(wifi) => void updateWifiConfig(wifi)}
        />
        <TrafficMorphPanel
          config={config.traffic_morph}
          status={telemetry.traffic_morph}
          onUpdate={(tm) => void updateTrafficConfig(tm)}
          onImportWireGuard={importVpsWireGuardConfig}
        />
        <div className="flex flex-col gap-4">
          <BluetoothGuardPanel
            config={config.bluetooth}
            status={telemetry.bluetooth}
            onUpdate={(bt) => void updateBluetoothConfig(bt)}
            onTriggerPairing={(secs) => void triggerBluetoothPairing(secs)}
          />
          <WatchlistPanel
            rules={config.sensitive_apps}
            onUpdate={(rules) => void updateWatchlist(rules)}
          />
        </div>
      </section>

      <footer className="border-t border-slate-800/80 pt-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
        <span>
          Platform: {capabilities.os_name} · EM: {capabilities.em.backend_name} · RF:{" "}
          {capabilities.rf.backend_name}
        </span>
        <span>
          Traffic: {capabilities.traffic.backend_name} · BT: {capabilities.bluetooth.backend_name}
        </span>
      </footer>
    </div>
  );
}

export default App;
