import { execFile } from "node:child_process";
import path from "node:path";

export type EndpointScoreInput = readonly [reliability: number | null, telegramMedianMs: number | null];

const scoreWire = (value: number | null): string | null =>
  value === null ? null : Object.is(value, -0) ? "-0" : String(value);

export function nativeScores(planner: string, rows: EndpointScoreInput[]): Promise<(number | null)[]> {
  const message = "native endpoint score planner failed";
  if (!path.isAbsolute(planner)) return Promise.reject(new Error(message + ": expected an absolute executable"));
  return new Promise((resolve, reject) => {
    try {
      const child = execFile(planner, ["endpoint-score-projection", "--json"], {
        encoding: "utf8", timeout: 5000, maxBuffer: 256 * 1024, env: {},
      }, (error, output) => {
        if (error) return reject(new Error(message));
        try {
          const values = JSON.parse(output) as unknown;
          if (!Array.isArray(values) || values.length !== rows.length ||
              !values.every((value) => value === null || (typeof value === "string" &&
                /^(?:NaN|-?Infinity|-?\d+(?:\.\d+)?)$/.test(value)))) throw new Error(message);
          resolve(values.map((value) => value === null ? null : Number(value)));
        } catch {
          reject(new Error(message));
        }
      });
      child.stdin?.on("error", () => reject(new Error(message)));
      child.stdin?.end(JSON.stringify(rows.map(([reliability, median]) => [scoreWire(reliability), scoreWire(median)])));
    } catch {
      reject(new Error(message));
    }
  });
}
