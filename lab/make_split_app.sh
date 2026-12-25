#!/bin/bash
# LAB ONLY (Ubuntu VM, rx-10): a small harmless app of our own with native code, as split packages (base, processor, screen, feature), signed with schemes v1 to v4,
# an .apks set, and the protobuf form of a bundle (.aab). Nothing is installed or run.   bash lab/make_split_app.sh NEWFOLDER
set -euo pipefail
[ ! -e "$1" ]; mkdir "$1"; cd "$1"
JAR=/usr/lib/android-sdk/platforms/android-23/android.jar
mkdir -p java/org/lab/lantern classes res/values res/drawable-mdpi res/drawable-xhdpi res/layout
cat > java/org/lab/lantern/Calc.java <<'J'
package org.lab.lantern;
public class Calc {
    static { System.loadLibrary("lantern"); }
    public static native int add(int a, int b);
    public native int mixUp(String word, int[] row);
    public static native int twice(int a);
    public static native int twice(int a, int b);
    public static native int later(int a);
    public int all(int x) { return add(x, 2) + twice(x) + twice(x, 3) + later(x); }
}
J
javac -source 8 -target 8 -d classes java/org/lab/lantern/Calc.java
dalvik-exchange --dex --output=classes.dex classes
cat > lantern.c <<'C'
typedef unsigned int u32; typedef void *obj;
u32 Java_org_lab_lantern_Calc_add(obj env, obj cls, u32 a, u32 b) { return a + b * 3; }
u32 Java_org_lab_lantern_Calc_mixUp(obj env, obj self, obj word, obj row) { return word == row; }
u32 Java_org_lab_lantern_Calc_twice__I(obj env, obj cls, u32 a) { u32 r = 0; while (a) { r += a & 1; a >>= 1; } return r; }
u32 Java_org_lab_lantern_Calc_twice__II(obj env, obj cls, u32 a, u32 b) { return a > b ? a - b : b - a; }
u32 Java_org_lab_lantern_Calc_gone(obj env, obj cls) { return 7; }
static u32 slow(obj env, obj cls, u32 a) { return a * 1000003u ^ a >> 7; }
static const struct { const char *name, *kinds; void *code; } ready[] = {{"later", "(I)I", (void *)slow}};
int JNI_OnLoad(obj vm, obj none) { obj env = 0; if ((*(int (***)(obj, obj *, int))vm)[6](vm, &env, 0x10006)) return -1;
  (*(int (***)(obj, obj, const void *, int))env)[215](env, vm, ready, 1); return 0x10006; }
C
build() { mkdir -p "lib/$1"; clang --target=$2 -O2 -fPIC -shared -nostdlib -fuse-ld=lld -Wl,-soname,liblantern.so,--hash-style=both,-s$3 -o "lib/$1/liblantern.so" lantern.c; }
build arm64-v8a aarch64-linux-android29 ,--pack-dyn-relocs=android+relr; build armeabi-v7a armv7a-linux-androideabi21 ,--pack-dyn-relocs=android; build x86_64 x86_64-linux-android29 ,--pack-dyn-relocs=relr; build x86 i686-linux-android21 ''
echo '<resources><string name="app_name">Lantern Lab</string></resources>' > res/values/s.xml
echo '<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android" android:orientation="vertical"/>' > res/layout/main.xml
python3 - <<'P'
import struct, zlib
for name, n in (("mdpi", 8), ("xhdpi", 16)):
    part = lambda k, d: struct.pack(">I", len(d)) + k + d + struct.pack(">I", zlib.crc32(k + d))
    open(f"res/drawable-{name}/dot.png", "wb").write(b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 2, 0, 0, 0)) + part(b"IDAT", zlib.compress((b"\0" + b"\x20\x80\x40" * n) * n)) + part(b"IEND", b""))
P
manifest() { cat <<M
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.lab.lantern" $1 android:versionCode="${2:-7}" android:versionName="1.7">
<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
$3
</manifest>
M
}
APP='<uses-permission android:name="android.permission.CAMERA"/><application android:label="@string/app_name" android:hasCode="true"><meta-data android:name="com.android.vending.splits.required" android:value="true"/><activity android:name=".Main" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter></activity></application>'
manifest "" 7 "$APP" > base.xml
aapt2 compile --dir res -o res.zip
aapt2 link -o base-u.apk --manifest base.xml -I $JAR --split screen-u.apk:xhdpi res.zip
zip -q base-u.apk classes.dex
for a in arm64-v8a armeabi-v7a x86_64; do n=${a//-/_}; manifest "split=\"config.$n\"" 7 '<application android:hasCode="false"/>' > c.xml; aapt2 link -o cpu-$n-u.apk --manifest c.xml -I $JAR; zip -q -0 cpu-$n-u.apk lib/$a/liblantern.so; done
manifest 'split="extra"' 7 '<application android:hasCode="true"/>' > c.xml; aapt2 link -o feature-u.apk --manifest c.xml -I $JAR; zip -q feature-u.apk classes.dex
manifest 'split="config.x86"' 8 '<application android:hasCode="false"/>' > c.xml; aapt2 link -o odd-u.apk --manifest c.xml -I $JAR; zip -q -0 odd-u.apk lib/x86/liblantern.so
manifest "" 7 "$APP" > whole.xml; aapt2 link -o whole-u.apk --manifest whole.xml -I $JAR res.zip; zip -q whole-u.apk classes.dex; zip -q -0 whole-u.apk lib/*/liblantern.so
for k in "one RSA 2048" "two EC 256" "dsa DSA 2048"; do set -- $k; keytool -genkeypair -keystore keys.p12 -storetype PKCS12 -storepass labpass -alias $1 -keyalg $2 -keysize $3 -dname "CN=Lab App $1" -validity 9000; done
key() { echo "--ks keys.p12 --ks-pass pass:labpass --ks-key-alias $1"; }
for u in *-u.apk; do cp $u ${u%-u.apk}-a.apk; apksigner sign $(key one) --v4-signing-enabled true --min-sdk-version 21 --out ${u%-u.apk}.apk ${u%-u.apk}-a.apk; done
apksigner sign $(key two) --v4-signing-enabled true --min-sdk-version 24 --out other-signer.apk cpu-x86_64-a.apk
apksigner sign $(key two) --v4-signing-enabled only --min-sdk-version 24 --out v4ec.apk whole-a.apk || echo "v4 alone is refused"
apksigner sign $(key two) --v4-signing-enabled true --min-sdk-version 24 --out v4ec.apk whole-a.apk
apksigner sign $(key dsa) --v3-signing-enabled false --min-sdk-version 21 --out dsa.apk whole-a.apk
apksigner rotate --out lineage --old-signer $(key one) --new-signer $(key two)
apksigner sign $(key one) --next-signer $(key two) --lineage lineage --min-sdk-version 21 --rotation-min-sdk-version 28 --v4-signing-enabled true --out rotated.apk whole-a.apk
apksigner sign $(key one) --next-signer $(key two) --lineage lineage --min-sdk-version 21 --out rotated31.apk whole-a.apk
mkdir set; cp base.apk set/base-master.apk; cp base.apk.idsig set/base-master.apk.idsig; cp screen.apk set/base-xhdpi.apk; for a in arm64_v8a armeabi_v7a x86_64; do cp cpu-$a.apk set/; done; cp feature.apk set/feature-master.apk
(cd set; zip -q -0 ../good.apks *.apk *.idsig)
mkdir bad; cp set/*.apk bad/; cp odd.apk bad/cpu-x86.apk; cp other-signer.apk bad/cpu-x86_64.apk
(cd bad; zip -q -0 ../bad.apks *.apk)
aapt2 convert --output-format proto -o proto.apk whole-u.apk
mkdir -p bundle/base/dex bundle/base/manifest; (cd bundle/base; unzip -q -o ../../proto.apk; mv AndroidManifest.xml manifest/; mv classes.dex dex/; [ ! -d META-INF ]; cd ..; printf '\n\x08\n\x061.15.6' > BundleConfig.pb; zip -q -r ../app.aab .)
ls -l *.apk *.apks *.aab *.idsig | awk '{print $5, $9}'
