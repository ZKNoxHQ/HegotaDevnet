import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { App } from "../App";
import { normalizeConfig } from "../config";
import { deploymentFor, withDeployment } from "../lib/deployments";
import { MOCK_CHAIN_ID } from "../lib/mock/chain";
import { mockFrametx } from "../lib/mock/frametx";
import { mockSdk } from "../lib/mock/sdk";

afterEach(cleanup);

// the shape written by contracts/script/Deploy.s.sol
const file = (chainId: number) => ({
  chainId,
  f1600HelperFalcon: "0x00000000000000000000000000000000000000f1",
  falcon1024: "0x00000000000000000000000000000000000000f2",
  falcon1024_7913: "0x00000000000000000000000000000000000000f3",
  f1600HelperDilithium: "0x00000000000000000000000000000000000000d1",
  mldsa65: "0x00000000000000000000000000000000000000d2",
  frameOps: "0x00000000000000000000000000000000000000a0",
  pqAccountImplementation: "0x00000000000000000000000000000000000000a1",
  falcon1024Proof: "0x00000000000000000000000000000000000000f4",
  falcon1024ProofCodehash: "0x" + "11".repeat(32),
  mldsa65Proof: "0x00000000000000000000000000000000000000d4",
  mldsa65ProofCodehash: "0x" + "22".repeat(32),
});

describe("deployments/<chainid>.json", () => {
  it("prefers pqAccountImplementationV2 (DeploySponsored.s.sol) and keeps V1 otherwise", () => {
    const v2 = { ...file(7), frameOpsV2: "0x00000000000000000000000000000000000000b0", pqAccountImplementationV2: "0x00000000000000000000000000000000000000b1" };
    expect(deploymentFor({ "7": v2 }, 7)!.pqAccountImpl).toBe("0x00000000000000000000000000000000000000b1");
    expect(deploymentFor({ "7": v2 }, 7)!.frameOpsV2).toBe("0x00000000000000000000000000000000000000b0");
    expect(deploymentFor({ "7": file(7) }, 7)!.pqAccountImpl).toBe("0x00000000000000000000000000000000000000a1");
  });

  it("V7 + mldsaWire (DeployMldsaMain.s.sol) replace the previous ML-DSA-65 verifier, only together", () => {
    const main = {
      ...file(7),
      pqAccountImplementationV6: "0x00000000000000000000000000000000000000b6",
      mldsaWire: "0x00000000000000000000000000000000000000c1",
      mldsa65p_7913: "0x00000000000000000000000000000000000000c2",
      mldsa65pSlab_7913: "0x00000000000000000000000000000000000000c3",
      mldsa65pHinted_7913: "0x00000000000000000000000000000000000000c4",
      mldsa65pKeyFactory: "0x00000000000000000000000000000000000000c3",
      mldsa65pLayout: "G3",
    };
    const without = deploymentFor({ "7": main }, 7)!;
    expect(without.relayVerifier.mldsa65).toBe("0x00000000000000000000000000000000000000d2");
    const d = deploymentFor({ "7": { ...main, pqAccountImplementationV7: "0x00000000000000000000000000000000000000b7" } }, 7)!;
    expect(d.pqAccountImpl).toBe("0x00000000000000000000000000000000000000b7");
    expect(d.relayVerifier.mldsa65).toBe("0x00000000000000000000000000000000000000c1");
    const d4 = deploymentFor({ "7": { ...main, pqAccountImplementationV7: "0x00000000000000000000000000000000000000b7", mldsaWire4x: "0x00000000000000000000000000000000000000c5" } }, 7)!;
    expect(d4.relayVerifier.mldsa65).toBe("0x00000000000000000000000000000000000000c5");
    expect(d.relayVerifier.mldsa65p).toBe("0x00000000000000000000000000000000000000c4");
    expect(withDeployment(normalizeConfig({}), d).mldsa65pKeyFactory).toBe("0x00000000000000000000000000000000000000c3");
    expect(withDeployment(normalizeConfig({}), d).mldsa65pLayout).toBe("G3");
  });

  it("lit l'entrée du chain id : vérifieurs PROOF, ERC-7913, implémentation", () => {
    const d = deploymentFor({ "7": file(7) }, 7)!;
    expect(d.proofVerifier).toEqual({
      mldsa65: "0x00000000000000000000000000000000000000d4",
      falcon1024: "0x00000000000000000000000000000000000000f4",
    });
    expect(d.relayVerifier).toEqual({
      mldsa65: "0x00000000000000000000000000000000000000d2",
      falcon1024: "0x00000000000000000000000000000000000000f3",
    });
    expect(d.pqAccountImpl).toBe("0x00000000000000000000000000000000000000a1");
  });

  it("autre chain id, chain id inconnu, fichier incohérent ou adresses invalides : rien", () => {
    expect(deploymentFor({ "7": file(7) }, 8)).toBeNull();
    expect(deploymentFor({ "7": file(7) }, null)).toBeNull();
    expect(deploymentFor({ "7": file(9) }, 7)).toBeNull();
    const d = deploymentFor({ "7": { ...file(7), mldsa65Proof: "0x1234", falcon1024Proof: "0x0000000000000000000000000000000000000000" } }, 7)!;
    expect(d.proofVerifier).toEqual({ mldsa65: undefined, falcon1024: undefined });
  });

  it("champ vide → adresse du déploiement ; champ saisi → gardé", () => {
    const cfg = normalizeConfig({
      verifiers: { falcon1024: { proofVerifier: "0x00000000000000000000000000000000000000ee" } },
    });
    const eff = withDeployment(cfg, deploymentFor({ "7": file(7) }, 7));
    expect(eff.verifiers.mldsa65.proofVerifier).toBe("0x00000000000000000000000000000000000000d4");
    expect(eff.verifiers.falcon1024.proofVerifier).toBe("0x00000000000000000000000000000000000000ee");
    expect(eff.verifiers.falcon1024.relayVerifier).toBe("0x00000000000000000000000000000000000000f3");
    expect(eff.pqAccountImpl).toBe("0x00000000000000000000000000000000000000a1");
    expect(withDeployment(cfg, null)).toBe(cfg);
  });

  it("l'écran Réseau affiche les adresses du déploiement du chain id lu", async () => {
    render(
      <App
        backend={{ mock: true, mockReason: "test", sdk: mockSdk, frametx: mockFrametx }}
        deployments={{ [String(MOCK_CHAIN_ID)]: file(MOCK_CHAIN_ID) }}
      />,
    );
    await screen.findByText(new RegExp(`deployments/${MOCK_CHAIN_ID}\\.json`));
    fireEvent.click(screen.getByRole("link", { name: "Network & contracts" }));
    fireEvent.click(screen.getByRole("radio", { name: /Custom/ }));
    expect(screen.getByPlaceholderText(/0x00000000000000000000000000000000000000d4 \(deployments/)).toBeTruthy();
    expect(screen.getByPlaceholderText(/0x00000000000000000000000000000000000000f4 \(deployments/)).toBeTruthy();
  });
});
