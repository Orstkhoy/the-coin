Pod::Spec.new do |s|
  s.name = 'CoinEngine'
  s.version = '0.7.3'
  s.summary = 'On-device COIN wallet'
  s.homepage = 'https://github.com/Orstkhoy/the-coin'
  s.author = 'The Coin contributors'
  s.license = { :type => 'See repository' }
  s.source = { :git => s.homepage }
  s.platform = :ios, '15.1'
  s.static_framework = true
  s.dependency 'ExpoModulesCore'
  s.source_files = 'CoinEngineModule.swift'
  s.vendored_frameworks = 'CoinCore.xcframework'
  s.frameworks = 'Security', 'SystemConfiguration'
  s.libraries = 'resolv', 'c++'
end
