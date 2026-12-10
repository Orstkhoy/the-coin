module.exports = {
  name: "The Coin", slug: "the-coin-wallet", version: "0.7.2", orientation: "portrait",
  userInterfaceStyle: "automatic", updates: { enabled: false },
  ios: { bundleIdentifier: "org.thecoin.wallet", supportsTablet: true, infoPlist: {
    NSFaceIDUsageDescription: "Unlock your COIN wallet and authorize private-key access.",
    NSBluetoothAlwaysUsageDescription: "Pair with your Ledger to verify addresses and sign payments."
  }},
  android: { package: "org.thecoin.wallet", allowBackup: false, permissions: [
    "android.permission.BLUETOOTH_SCAN","android.permission.BLUETOOTH_CONNECT",
    "android.permission.ACCESS_FINE_LOCATION","android.permission.USE_BIOMETRIC"
  ], blockedPermissions: ["android.permission.RECORD_AUDIO"] },
  plugins: [
    ["expo-camera", {cameraPermission:"Scan a COIN address or PSBT.",recordAudioAndroid:false,barcodeScannerEnabled:true}],
    ["react-native-ble-plx", {neverForLocation:true, bluetoothAlwaysPermission:"Connect to your Ledger hardware wallet."}],
    ["expo-build-properties", {android:{minSdkVersion:30,usesCleartextTraffic:false,buildArchs:["arm64-v8a","x86_64"]}}],
    "./scripts/release-config"
  ]
};
