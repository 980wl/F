package com.fproxy.client;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.net.Uri;
import android.os.Build;
import androidx.core.content.FileProvider;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.json.JSONArray;
import org.json.JSONObject;

public final class UpdateManager {
    // 内置更新清单地址：0.5.7 起写死在这里，界面上不再显示、不用手动填写，
    // 旧版保存过的地址在首次检查更新时删掉。CI 编译时传入的 BuildConfig.APP_UPDATE_MANIFEST
    // 是同一地址（见 core-release.yml 的 -PfUpdateManifest），改仓库名时两处一起改。
    public static final String DEFAULT_UPDATE_MANIFEST =
            "https://github.com/980wl/F/releases/latest/download/f-updates.json";
    public static final String RELEASES = "https://api.github.com/repos/SagerNet/sing-box/releases/latest";
    public static final String[] RULE_NAMES = new String[]{"geoip-cn.srs", "geosite-cn.srs"};
    public static final String[] RULE_URLS = new String[]{
            "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"
    };

    public interface Progress {
        void step(String message);

        /** 带百分比的进度；percent 为 -1 表示总量未知（不确定进度）。 */
        default void fraction(String message, int percent) {
            step(message);
        }
    }

    /** “更新全部”的步骤进度：按总步数把每一步换算成百分比。 */
    private static final class StepProgress {
        private final Progress progress;
        private final int total;
        private int done;

        StepProgress(Progress progress, int total) {
            this.progress = progress;
            this.total = Math.max(total, 1);
        }

        void next(String message) {
            progress.fraction(message, done * 100 / total);
            done++;
        }

        void finish() {
            progress.fraction("", 100);
        }
    }

    private static String mb(long bytes) {
        return String.format(Locale.US, "%.1f", bytes / 1048576.0);
    }

    public static class Result {
        public JSONObject appRelease;
        public String officialStableVersion = BuildConfig.CORE_VERSION;
        public final List<String> report = new ArrayList<>();

        public String asText() {
            StringBuilder sb = new StringBuilder();
            for (String line : report) {
                sb.append(line).append('\n');
            }
            return sb.toString().trim();
        }
    }

    private UpdateManager() {
    }

    static boolean canInstallRelease(
            JSONObject release, String officialStable, String currentCore, int currentVersionCode) throws Exception {
        String coreVer = release.getString("core_version");
        if (!coreVer.matches("[0-9]+\\.[0-9]+\\.[0-9]+")) {
            throw new SecurityException("更新包不是正式内核版本");
        }
        return compareVersion(coreVer, currentCore) >= 0
                && compareVersion(coreVer, officialStable) <= 0
                && release.getInt("version_code") > currentVersionCode
                && release.getString("apk_url").startsWith("https://")
                && release.getString("sha256").matches("(?i)[a-f0-9]{64}");
    }

    public static int compareVersion(String a, String b) {
        String[] pa = a.split("\\.");
        String[] pb = b.split("\\.");
        for (int i = 0; i < 3; i++) {
            int va = Integer.parseInt(pa[i]);
            int vb = Integer.parseInt(pb[i]);
            if (va != vb) {
                return Integer.compare(va, vb);
            }
        }
        return 0;
    }

    @SuppressWarnings("deprecation")
    public static void downloadAndInstall(Context context, JSONObject release, Progress progress) throws Exception {
        String apkUrl = release.getString("apk_url");
        if (!apkUrl.startsWith("https://")) {
            throw new SecurityException("安装包必须是 HTTPS");
        }
        progress.fraction("下载新版本 F 安装包", 0);
        File dir = new File(context.getCacheDir(), "updates");
        dir.mkdirs();
        File apkFile = new File(dir, "F-update.apk");
        // 下载上限放宽到 220 MB：自编译内核后 APK 约 155 MB，旧上限 160 MB 余量太小。
        int[] lastPercent = {-1};
        NetFetch.downloadTo(apkUrl, apkFile, 220000000L, release.getString("sha256"),
                (downloaded, total) -> {
                    if (total > 0) {
                        int percent = (int) (downloaded * 100 / total);
                        if (percent != lastPercent[0]) {
                            lastPercent[0] = percent;
                            progress.fraction("下载新版本 F 安装包：" + percent + "%（"
                                    + mb(downloaded) + " / " + mb(total) + " MB）", percent);
                        }
                    } else {
                        progress.fraction("下载新版本 F 安装包：已下载 " + mb(downloaded) + " MB", -1);
                    }
                });
        progress.fraction("验证安装包签名与版本", 100);

        PackageManager pm = context.getPackageManager();
        int sigFlags = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                ? PackageManager.GET_SIGNING_CERTIFICATES
                : PackageManager.GET_SIGNATURES;
        PackageInfo archiveInfo = pm.getPackageArchiveInfo(
                apkFile.getAbsolutePath(), sigFlags | PackageManager.GET_META_DATA);
        PackageInfo installedInfo = pm.getPackageInfo(context.getPackageName(), sigFlags);

        if (archiveInfo == null || !context.getPackageName().equals(archiveInfo.packageName)) {
            throw new SecurityException("安装包包名不匹配");
        }
        long archiveVer = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                ? archiveInfo.getLongVersionCode()
                : archiveInfo.versionCode;
        if (archiveVer <= BuildConfig.VERSION_CODE || archiveVer != release.getLong("version_code")) {
            throw new SecurityException("安装包版本号不匹配或不是新版");
        }
        if (archiveInfo.applicationInfo == null
                || archiveInfo.applicationInfo.metaData == null
                || !release.getString("core_version").equals(
                        archiveInfo.applicationInfo.metaData.getString("com.fproxy.CORE_VERSION"))) {
            throw new SecurityException("安装包内核声明与更新清单不匹配");
        }

        Signature[] archiveSigs = null;
        Signature[] installedSigs = null;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                && archiveInfo.signingInfo != null
                && installedInfo.signingInfo != null) {
            archiveSigs = archiveInfo.signingInfo.getApkContentsSigners();
            installedSigs = installedInfo.signingInfo.getApkContentsSigners();
        } else {
            PackageInfo aLegacy = pm.getPackageArchiveInfo(apkFile.getAbsolutePath(), PackageManager.GET_SIGNATURES);
            PackageInfo iLegacy = pm.getPackageInfo(context.getPackageName(), PackageManager.GET_SIGNATURES);
            if (aLegacy == null || iLegacy == null) {
                throw new SecurityException("无法读取安装包签名");
            }
            archiveSigs = aLegacy.signatures;
            installedSigs = iLegacy.signatures;
        }

        if (archiveSigs == null
                || installedSigs == null
                || archiveSigs.length != 1
                || installedSigs.length != 1
                || !MessageDigest.isEqual(archiveSigs[0].toByteArray(), installedSigs[0].toByteArray())) {
            throw new SecurityException("安装包证书与当前 F 不一致");
        }

        Uri uri = FileProvider.getUriForFile(context, context.getPackageName() + ".files", apkFile);
        Intent intent = new Intent(Intent.ACTION_VIEW)
                .setDataAndType(uri, "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_GRANT_READ_URI_PERMISSION);
        context.startActivity(intent);
    }

    public static String latestOfficialStable() throws Exception {
        JSONArray arr = new JSONArray().put(new JSONObject(NetFetch.text(RELEASES, 2000000)));
        String best = null;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject rel = arr.getJSONObject(i);
            if (rel.optBoolean("draft", true) || rel.optBoolean("prerelease", true)) {
                continue;
            }
            String tag = rel.optString("tag_name");
            if (!tag.matches("v[0-9]+\\.[0-9]+\\.[0-9]+")) {
                continue;
            }
            String ver = tag.substring(1);
            if (best == null || compareVersion(ver, best) > 0) {
                best = ver;
            }
        }
        if (best != null) {
            return best;
        }
        throw new IOException("官方版本列表中没有稳定版");
    }

    private static String safe(Exception e) {
        return e.getMessage() == null
                ? e.getClass().getSimpleName()
                : CrashDiary.redact(e.getMessage().replace('\n', ' '));
    }

    public static Result updateAll(Context context, NodeStore store, Progress progress) {
        Result result = new Result();
        JSONArray subs = null;
        try {
            subs = store.subscriptions();
        } catch (Exception e) {
            result.report.add("读取订阅失败：" + safe(e));
        }
        // 总步数 = 订阅数 + Geo 规则 + 应用清单 + 内核检查 + F 更新检查，
        // 进度条按步推进，不再只有一行文字看不出动静。
        StepProgress steps = new StepProgress(progress,
                (subs == null ? 0 : subs.length()) + RULE_NAMES.length + 3);
        if (subs != null) {
            int ok = 0;
            int fail = 0;
            for (int i = 0; i < subs.length(); i++) {
                JSONObject sub = subs.optJSONObject(i);
                String name = sub == null ? "订阅" : sub.optString("name", "订阅");
                steps.next("更新订阅：" + name);
                try {
                    String id = sub.getString("id");
                    String body = NetFetch.text(sub.getString("url"), 2000000);
                    store.replaceSubscription(id, body);
                    ok++;
                } catch (Exception e) {
                    fail++;
                    result.report.add("订阅「" + name + "」更新失败，已保留旧节点：" + safe(e));
                }
            }
            result.report.add("订阅：成功 " + ok + "，失败 " + fail);
        }

        File rulesDir = new File(context.getFilesDir(), "rules");
        rulesDir.mkdirs();
        int geoOk = 0;
        for (int i = 0; i < RULE_NAMES.length; i++) {
            String ruleName = RULE_NAMES[i];
            steps.next("更新 Geo 规则：" + ruleName);
            try {
                byte[] bytes = NetFetch.bytes(RULE_URLS[i], 10000000);
                if (bytes.length < 1024 || bytes[0] != 'S' || bytes[1] != 'R' || bytes[2] != 'S') {
                    throw new IOException("规则集过小或签名头不是 SRS");
                }
                File tmp = new File(rulesDir, ruleName + ".tmp");
                File dst = new File(rulesDir, ruleName);
                try (FileOutputStream out = new FileOutputStream(tmp)) {
                    out.write(bytes);
                    out.flush();
                    out.getFD().sync();
                }
                try {
                    Files.move(tmp.toPath(), dst.toPath(),
                            StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (Exception moveErr) {
                    Files.move(tmp.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING);
                }
                geoOk++;
            } catch (Exception e) {
                result.report.add(ruleName + " 更新失败，已保留原文件：" + safe(e));
            }
        }
        result.report.add("Geo .srs：成功 " + geoOk + "/" + RULE_NAMES.length);

        steps.next("更新中国大陆应用包名清单");
        try {
            int count = AppDirectPolicy.update(context);
            result.report.add("国内应用清单：已更新 " + count + " 条，重连后应用");
        } catch (Exception e) {
            result.report.add("国内应用清单更新失败，保留内置/已有规则：" + safe(e));
        }
        result.report.add("大陆 IP 与应用直连规则在下次连接时生效；浏览器不整应用直连。");

        steps.next("检查 sing-box 官方稳定版");
        try {
            String latest = latestOfficialStable();
            result.officialStableVersion = latest;
            result.report.add("官方稳定内核：v" + latest + "（当前 v" + BuildConfig.CORE_VERSION + "）");
            String source = updateSource(context);
            steps.next("检查 F 应用更新");
            try {
                JSONObject manifest = new JSONObject(NetFetch.text(source, 80000));
                if (canInstallRelease(manifest, result.officialStableVersion,
                        BuildConfig.CORE_VERSION, BuildConfig.VERSION_CODE)) {
                    result.appRelease = manifest;
                    result.report.add("F 稳定版更新包已就绪，需要用户确认安装");
                } else {
                    result.report.add("没有可安装且匹配官方稳定版的 F 更新包");
                }
            } catch (Exception e) {
                result.report.add("检查 F 应用更新失败：" + safe(e));
            }
        } catch (Exception e) {
            result.report.add("检查内核版本失败：" + safe(e));
        }
        steps.finish();
        return result;
    }

    public static String updateSource(Context context) {
        // 0.5.7：删掉旧版保存过的更新地址（比如原来手动填的旧仓库地址），之后只用内置新地址。
        context.getSharedPreferences("updates", Context.MODE_PRIVATE)
                .edit().remove("manifest").apply();
        if (!BuildConfig.APP_UPDATE_MANIFEST.trim().isEmpty()) {
            return BuildConfig.APP_UPDATE_MANIFEST;
        }
        return DEFAULT_UPDATE_MANIFEST;
    }
}
