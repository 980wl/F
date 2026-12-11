package com.fproxy.client;
import java.util.List;
import org.junit.Test;
import org.json.*;
import static org.junit.Assert.*;
public class ConfigTest {
 @Test public void hy2DefaultPortAndTls()throws Exception{
  JSONObject n=NodeParser.fromUri("hy2://p%2Bss@example.com?sni=edge.example&insecure=true&security=none#Test");
  assertEquals(443,n.getInt("server_port"));assertEquals("p+ss",n.getString("password"));
  assertTrue(n.getJSONObject("tls").getBoolean("enabled"));assertTrue(n.getJSONObject("tls").getBoolean("insecure"));
 }
 @Test public void tuicCredentialsAndIpv6()throws Exception{
  JSONObject n=NodeParser.fromUri("tuic://00000000-0000-0000-0000-000000000001:p%3Aa@[2001:db8::1]:443?congestion_control=cubic&alpn=h3");
  assertEquals("2001:db8::1",n.getString("server"));assertEquals("p:a",n.getString("password"));
  assertEquals("cubic",n.getString("congestion_control"));assertEquals("h3",n.getJSONObject("tls").getJSONArray("alpn").getString(0));
 }
 private static final String REALITY_LINK =
     "vless://00000000-0000-0000-0000-000000000001@example.com:443"
         + "?security=reality&flow=xtls-rprx-vision&sni=edge.example&pbk=test-public-key&sid=1234";

 @Test public void realityShareLinkEnablesUtlsAndUsesFingerprint() throws Exception {
  JSONObject tls = NodeParser.fromUri(REALITY_LINK + "&fp=firefox").getJSONObject("tls");
  assertTrue(tls.getJSONObject("reality").getBoolean("enabled"));
  assertEquals("test-public-key", tls.getJSONObject("reality").getString("public_key"));
  assertTrue(tls.getJSONObject("utls").getBoolean("enabled"));
  assertEquals("firefox", tls.getJSONObject("utls").getString("fingerprint"));
  JSONObject defaults = NodeParser.fromUri(REALITY_LINK).getJSONObject("tls").getJSONObject("utls");
  assertTrue(defaults.getBoolean("enabled"));
  assertEquals("chrome", defaults.getString("fingerprint"));
 }

 @Test public void legacyRealityNodesAreRepairedForVpnAndProbe() throws Exception {
  JSONObject node = NodeParser.fromUri(REALITY_LINK);
  node.getJSONObject("tls").remove("utls");
  String[] configs = {SingConfig.mainlandSplit(node, "/test/geoip-cn.srs"), SingConfig.probe(node, 12345)};
  for (String config : configs) {
   JSONObject utls = outboundTls(config).getJSONObject("utls");
   assertTrue(utls.getBoolean("enabled"));
   assertEquals("chrome", utls.getString("fingerprint"));
  }
  assertFalse(node.getJSONObject("tls").has("utls"));
 }

 @Test public void existingRealityFingerprintIsKeptAndPlainTlsIsUntouched() throws Exception {
  JSONObject node = NodeParser.fromUri(REALITY_LINK + "&fp=firefox");
  node.getJSONObject("tls").getJSONObject("utls").put("enabled", false);
  JSONObject utls = outboundTls(SingConfig.global(node)).getJSONObject("utls");
  assertTrue(utls.getBoolean("enabled"));
  assertEquals("firefox", utls.getString("fingerprint"));

  JSONObject ordinary = NodeParser.fromUri("vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls");
  assertFalse(outboundTls(SingConfig.global(ordinary)).has("utls"));
 }

 private static JSONObject outboundTls(String config) throws Exception {
  return new JSONObject(config).getJSONArray("outbounds").getJSONObject(0).getJSONObject("tls");
 }

 @Test public void globalRoutesAndDns()throws Exception{
  JSONObject root=new JSONObject(SingConfig.global(NodeParser.fromUri("hy2://pass@127.0.0.1:443")));
  assertEquals(2,root.getJSONArray("inbounds").getJSONObject(0).getJSONArray("address").length());
  assertEquals("F-PROXY",root.getJSONObject("route").getString("final"));
  assertEquals("F-PROXY",root.getJSONObject("dns").getJSONArray("servers").getJSONObject(0).getString("detour"));
  assertEquals("bootstrap",root.getJSONObject("route").getString("default_domain_resolver"));
 }

 @Test public void autoGroupBuildsUrltestWithAllNodes() throws Exception {
  List<JSONObject> nodes = List.of(
      NodeParser.fromUri("hy2://pass@127.0.0.1:443"),
      NodeParser.fromUri("vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls"));
  JSONObject root = new JSONObject(SingConfig.mainlandSplitAuto(nodes, "/test/geoip-cn.srs"));
  JSONArray outbounds = root.getJSONArray("outbounds");
  assertEquals(4, outbounds.length());
  assertEquals("F-NODE-1", outbounds.getJSONObject(0).getString("tag"));
  assertEquals("127.0.0.1", outbounds.getJSONObject(0).getString("server"));
  assertEquals("F-NODE-2", outbounds.getJSONObject(1).getString("tag"));
  assertEquals("example.com", outbounds.getJSONObject(1).getString("server"));
  JSONObject group = outbounds.getJSONObject(2);
  assertEquals("urltest", group.getString("type"));
  assertEquals("F-PROXY", group.getString("tag"));
  assertEquals("https://www.gstatic.com/generate_204", group.getString("url"));
  assertEquals("3m", group.getString("interval"));
  assertEquals(50, group.getInt("tolerance"));
  JSONArray members = group.getJSONArray("outbounds");
  assertEquals(2, members.length());
  assertEquals("F-NODE-1", members.getString(0));
  assertEquals("F-NODE-2", members.getString(1));
  assertEquals("F-DIRECT", outbounds.getJSONObject(3).getString("tag"));
  assertEquals("F-PROXY", root.getJSONObject("route").getString("final"));
  assertEquals("F-PROXY", root.getJSONObject("dns").getJSONArray("servers").getJSONObject(0).getString("detour"));
 }

 @Test(expected = IllegalArgumentException.class)
 public void autoGroupRejectsEmptyNodes() throws Exception {
  SingConfig.globalAuto(List.of());
 }

 @Test public void autoGroupRepairsRealityPerMember() throws Exception {
  JSONObject node = NodeParser.fromUri(REALITY_LINK);
  node.getJSONObject("tls").remove("utls");
  JSONObject root = new JSONObject(SingConfig.globalAuto(List.of(node)));
  JSONObject member = root.getJSONArray("outbounds").getJSONObject(0);
  assertEquals("F-NODE-1", member.getString("tag"));
  JSONObject utls = member.getJSONObject("tls").getJSONObject("utls");
  assertTrue(utls.getBoolean("enabled"));
  assertEquals("chrome", utls.getString("fingerprint"));
  assertFalse(node.getJSONObject("tls").has("utls"));
 }

 @Test public void winBackupConvertsGroupsAndSkipsBadNodes() throws Exception {
  JSONObject backup = new JSONObject()
      .put("format", "SingBox-WIN-Backup-v1")
      .put("exported_at", "2026-12-09T22:00:00")
      .put("groups", new JSONArray()
          .put(new JSONObject()
              .put("id", "sub_abc")
              .put("name", "机场订阅")
              .put("url", "https://example.com/sub")
              .put("is_subscription", true)
              .put("updated_at", "2026-12-09T21:00:00")
              .put("nodes", new JSONArray()
                  .put(winNode("节点A", "vless", new JSONObject()
                      .put("type", "vless").put("server", "a.example.com").put("server_port", 443)
                      .put("uuid", "00000000-0000-0000-0000-000000000001")))
                  .put(winNode("节点B", "hysteria2", new JSONObject()
                      .put("type", "hysteria2").put("server", "b.example.com").put("server_port", 8443)
                      .put("password", "secret")))
                  .put(new JSONObject().put("name", "坏节点")
                      .put("outbound", new JSONObject().put("type", "vless")))))
          .put(new JSONObject()
              .put("id", "manual_1")
              .put("name", "手动分组")
              .put("is_subscription", false)
              .put("nodes", new JSONArray()
                  .put(winNode("", "trojan", new JSONObject()
                      .put("type", "trojan").put("server", "c.example.com").put("server_port", 443)
                      .put("password", "pw"))))));
  JSONObject converted = NodeStore.convertWinBackup(backup);
  assertEquals(1, converted.getInt("skipped"));
  JSONArray subs = converted.getJSONArray("subscriptions");
  assertEquals(1, subs.length());
  assertTrue(subs.getJSONObject(0).getString("id").startsWith("sub:"));
  assertEquals("机场订阅", subs.getJSONObject(0).getString("name"));
  assertEquals("https://example.com/sub", subs.getJSONObject(0).getString("url"));
  assertEquals(0, subs.getJSONObject(0).getInt("updated"));
  JSONArray nodes = converted.getJSONArray("nodes");
  assertEquals(3, nodes.length());
  String subId = subs.getJSONObject(0).getString("id");
  assertEquals(subId, nodes.getJSONObject(0).optString("source"));
  assertTrue(nodes.getJSONObject(0).getString("id").startsWith(subId + ":"));
  assertEquals("节点A", nodes.getJSONObject(0).getJSONObject("config").getString("tag"));
  assertEquals("a.example.com", nodes.getJSONObject(0).getJSONObject("config").getString("server"));
  assertEquals("00000000-0000-0000-0000-000000000001", nodes.getJSONObject(0).getJSONObject("config").getString("uuid"));
  assertEquals("manual", nodes.getJSONObject(2).optString("source"));
  assertEquals("c.example.com:443", nodes.getJSONObject(2).getJSONObject("config").getString("tag"));
 }

 @Test(expected = IllegalArgumentException.class)
 public void winBackupWithoutGroupsRejected() throws Exception {
  NodeStore.convertWinBackup(new JSONObject().put("format", "SingBox-WIN-Backup-v1"));
 }

 private static JSONObject winNode(String name, String protocol, JSONObject outbound) throws Exception {
  return new JSONObject()
      .put("id", "id-" + name)
      .put("name", name)
      .put("protocol", protocol)
      .put("server", outbound.optString("server"))
      .put("port", outbound.optInt("server_port"))
      .put("outbound", outbound);
 }

 @Test public void appUpdateAcceptsSameCoreOnlyWithHigherVersionCode() throws Exception {
  JSONObject release = new JSONObject()
      .put("core_version", "1.14.4").put("version_code", 8)
      .put("apk_url", "https://example.com/F-SingBox.apk").put("sha256", "a".repeat(64));
  assertTrue(UpdateManager.canInstallRelease(release, "1.14.4", "1.14.4", 7));
  assertFalse(UpdateManager.canInstallRelease(release, "1.14.4", "1.14.4", 8));
  assertFalse(UpdateManager.canInstallRelease(release, "1.14.5", "1.14.5", 7));
  release.put("core_version", "1.14.5");
  assertFalse(UpdateManager.canInstallRelease(release, "1.14.4", "1.14.4", 7));
  assertTrue(UpdateManager.canInstallRelease(release, "1.14.5", "1.14.4", 7));
  release.put("sha256", "invalid");
  assertFalse(UpdateManager.canInstallRelease(release, "1.14.5", "1.14.4", 7));
 }

 @Test public void stableVersionComparison(){assertTrue(UpdateManager.compareVersion("1.14.10","1.14.4")>0);}
 @Test(expected=IllegalArgumentException.class) public void emptyNodeRejected()throws Exception{SingConfig.global(null);}
 @Test public void probeUsesLoopbackProxyWithoutTun()throws Exception{
  JSONObject root=new JSONObject(SingConfig.probe(NodeParser.fromUri("hy2://pass@127.0.0.1:443"),12345));
  JSONObject inbound=root.getJSONArray("inbounds").getJSONObject(0);
  assertEquals("mixed",inbound.getString("type"));assertEquals("127.0.0.1",inbound.getString("listen"));
  assertEquals(12345,inbound.getInt("listen_port"));
  assertEquals("F-PROXY",root.getJSONObject("route").getString("final"));
  assertEquals(0,root.getJSONObject("route").getJSONArray("rules").length());
 }

 @Test public void interfacePrefixesNeverCarryIpv6Zones(){
  assertEquals("fe80::abcd/64",AddressText.prefix("fe80::abcd%wlan0",64));
  assertEquals("fe80::1/64",AddressText.prefix("fe80::1%4",64));
  assertEquals("192.0.2.1/24",AddressText.prefix("192.0.2.1",24));
 }

 @Test public void remoteDnsIsCloudflareDohThroughProxy()throws Exception{
  JSONObject root=new JSONObject(SingConfig.global(NodeParser.fromUri("hy2://pass@127.0.0.1:443")));
  JSONObject dns=root.getJSONObject("dns").getJSONArray("servers").getJSONObject(0);
  assertEquals("https",dns.getString("type"));assertEquals("1.1.1.1",dns.getString("server"));
  assertEquals(443,dns.getInt("server_port"));assertEquals("/dns-query",dns.getString("path"));
  assertEquals("cloudflare-dns.com",dns.getJSONObject("tls").getString("server_name"));
  assertEquals("F-PROXY",dns.getString("detour"));
 }


 @Test public void importsHysteriaGeckoAndBbrFromShareLink() throws Exception {
  JSONObject node = NodeParser.fromUri("hy2://auth@example.com:443?obfs=gecko&obfs-password=secret&bbr-profile=conservative");
  assertEquals("gecko", node.getJSONObject("obfs").getString("type"));
  assertEquals("secret", node.getJSONObject("obfs").getString("password"));
  assertEquals("conservative", node.getString("bbr_profile"));
 }

 @Test public void importSkipsBadLinesAndReportsThem() throws Exception {
  NodeParser.ParseResult res = NodeParser.parseDocumentDetailed(
      "香港节点\n"
          + "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls#香港 01\n"
          + "节点：hy2://pass@127.0.0.1:443#日本\n"
          + "https://example.com/subscribe?token=abc\n"
          + "trojan://pw@example.org:443#美国");
  assertEquals(3, res.nodes.size());
  assertEquals("香港 01", res.nodes.get(0).getString("tag"));
  assertEquals("日本", res.nodes.get(1).getString("tag"));
  assertEquals("美国", res.nodes.get(2).getString("tag"));
  assertEquals(2, res.failures.size());
  assertTrue(res.failures.get(0).startsWith("第 1 行"));
  assertTrue(res.failures.get(1).startsWith("第 4 行"));
  assertTrue(res.failures.get(1).contains("添加订阅"));
 }

 @Test public void importAllBadKeepsSpecificError() {
  try {
   NodeParser.parseDocument("https://example.com/sub");
   fail("expected IllegalArgumentException");
  } catch (IllegalArgumentException e) {
   assertTrue(e.getMessage().contains("添加订阅"));
  } catch (Exception e) {
   fail("unexpected exception: " + e);
  }
 }

 @Test public void importExtractsTwoLinksFromOneLine() throws Exception {
  NodeParser.ParseResult res = NodeParser.parseDocumentDetailed(
      "hy2://pass@127.0.0.1:443#甲 trojan://pw@example.org:443#乙");
  assertEquals(2, res.nodes.size());
  assertEquals("甲", res.nodes.get(0).getString("tag"));
  assertEquals("乙", res.nodes.get(1).getString("tag"));
  assertTrue(res.failures.isEmpty());
 }

 @Test public void preservesExplicitGeckoPacketSizesFromClash() throws Exception {
  JSONObject node = NodeParser.parseDocument("""
      proxies:
        - {name: Mobile, type: hysteria2, server: example.com, port: 443, password: auth, obfs: gecko, obfs-password: secret, obfs-min-packet-size: 512, obfs-max-packet-size: 1100, bbr-profile: conservative}
      """).get(0);
  JSONObject obfs = node.getJSONObject("obfs");
  assertEquals("gecko", obfs.getString("type"));
  assertEquals(512, obfs.getInt("min_packet_size"));
  assertEquals(1100, obfs.getInt("max_packet_size"));
  assertEquals("conservative", node.getString("bbr_profile"));
 }
}
