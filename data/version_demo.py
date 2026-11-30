"""문자열 비교와 Debian 버전 비교가 왜 다른지 보여준다. (가이드 10단계, 발표 근거)

실행: python data/version_demo.py
앞의 두 줄은 수집한 실제 수정 버전, 뒤의 세 줄은 비교 원리를 보여주는 예시다.
"""
from debian.debian_support import Version

pairs = [
    # 우리가 수집한 실제 24.04 수정 버전 (data/raw/ubuntu)
    ("2.4.58-1ubuntu8.7", "2.4.58-1ubuntu8.10"),       # apache2: CVE-2024-43204 수정 < CVE-2025-55753 수정
    ("1:9.6p1-3ubuntu13.3", "1:9.6p1-3ubuntu13.15"),   # openssh: CVE-2024-6387 수정 < CVE-2026-3497 수정
    # 원리를 보여주는 예시
    ("2.4.58-1ubuntu8.9", "2.4.58-1ubuntu8.10"),   # 8.9 < 8.10 이어야 함
    ("1:9.6p1-3ubuntu13.5", "9.7p1-1"),            # 앞의 "1:"(epoch)가 있으면 항상 더 큼
    ("2.4.58-1ubuntu8", "2.4.58-1ubuntu8.1"),
]
for installed, fixed in pairs:
    print(f"{installed:22} < {fixed:22} | 문자열: {str(installed < fixed):5} | Version: {Version(installed) < Version(fixed)}")

# 영향 판정 규칙 (generate_synthetic.py의 is_affected)
#   status = needed   → 수정 버전이 아직 없음 → 영향 있음
#   status = released → Version(설치 버전) < Version(수정 버전) 이면 영향 있음
#   그 외 상태        → 조치 건을 만들지 않음
