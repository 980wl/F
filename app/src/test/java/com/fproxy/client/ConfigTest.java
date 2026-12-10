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
