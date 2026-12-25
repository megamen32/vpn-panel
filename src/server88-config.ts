import { assertSharedLanPorts } from "./lan-proxy-contract.js";
import {
  withRegionalUsLane,
  withServiceCatalogLanRules,
  withStableDeLane,
  withVusaSmartEdgeLanes,
  type XrayConfigWithRouting,
  type UsLaneSelector,
  type VusaEdgePlanner,
} from "./lan-us-config.js";
import type { ServiceCatalogLanRule } from "./service-catalog-projection-native-adapter.js";
import type { ServiceRoutingProjection } from "./service-catalog-activation.js";
import {
  renderTelegramTransparentLaneCandidate,
  type TelegramTransparentLaneConfig,
} from "./telegram-transparent-lane.js";

/** Pure canonical assembly, shared by deployment and tests with nonsecret inputs. */
export function renderServer88Config(
  base: XrayConfigWithRouting,
  regional: XrayConfigWithRouting,
  options: {
    enabledEndpointIds?: ReadonlySet<string>;
    selectUsLane?: UsLaneSelector;
    planVusaEdge?: VusaEdgePlanner;
    serviceCatalog?: ServiceRoutingProjection | null;
    serviceCatalogLanRules?: readonly ServiceCatalogLanRule[];
    telegramLane?: TelegramTransparentLaneConfig;
  } = {},
): XrayConfigWithRouting {
  const withLanes = withVusaSmartEdgeLanes(withRegionalUsLane(
    withStableDeLane(base, options.enabledEndpointIds),
    regional,
    options.enabledEndpointIds,
    options.selectUsLane,
  ), options.planVusaEdge);
  let generated = options.serviceCatalog
    ? withServiceCatalogLanRules(withLanes, options.serviceCatalog, options.serviceCatalogLanRules)
    : withLanes;
  if (options.telegramLane) {
    generated = renderTelegramTransparentLaneCandidate(generated, options.telegramLane) as unknown as XrayConfigWithRouting;
  }
  assertSharedLanPorts(generated.inbounds as Array<Record<string, unknown>>);
  return generated;
}
