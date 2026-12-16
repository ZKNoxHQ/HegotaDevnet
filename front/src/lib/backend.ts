import { ENV_MOCK } from "../config";
import { mockFrametx } from "./mock/frametx";
import { mockSdk } from "./mock/sdk";
import type { Backend } from "./types";

const mockBackend = (reason: string): Backend => ({ mock: true, mockReason: reason, sdk: mockSdk, frametx: mockFrametx });

/** Choisit les vrais packages ou les mocks. Ne lève jamais : en cas de problème, mock avec la raison. */
export async function loadBackend(): Promise<Backend> {
  if (ENV_MOCK) return mockBackend("VITE_MOCK=1");
  const absent = [!__PQH_SDK_AVAILABLE__ && "@pqh/sdk", !__PQH_FRAMETX_AVAILABLE__ && "@pqh/frametx"].filter(Boolean);
  if (absent.length) return mockBackend(`package(s) absent(s) ou non construit(s) : ${absent.join(", ")}`);
  try {
    const { loadReal } = await import("./real");
    const real = loadReal();
    if (real.problems.length) return mockBackend(`exports manquants : ${real.problems.join(", ")}`);
    return { mock: false, sdk: real.sdk, frametx: real.frametx };
  } catch (e) {
    return mockBackend(`chargement des packages impossible : ${(e as Error).message}`);
  }
}
