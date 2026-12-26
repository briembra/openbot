import { app } from "electron";
import { NetworkShield } from "./shield";

let instance: NetworkShield | null = null;

/** Process-wide Network Shield. The main process owns the proxy, ledger and exit rotation. */
export function getNetworkShield(): NetworkShield {
  if (instance === null) instance = new NetworkShield(app.getPath("userData"));
  return instance;
}
