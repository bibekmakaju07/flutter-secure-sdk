Pod::Spec.new do |s|
  s.name = 'flutter_banking_security'
  s.version = '1.0.0'
  s.summary = 'Banking device and network controls'
  s.homepage = 'https://github.com/bibekmakaju07/flutter-secure-sdk'
  s.license = { :file => '../LICENSE' }
  s.author = 'flutter_banking_security'
  s.source = { :path => '.' }
  s.source_files = 'flutter_banking_security/Sources/**/*.swift'
  s.dependency 'Flutter'
  s.platform = :ios, '14.0'
  s.swift_version = '5.0'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
end
