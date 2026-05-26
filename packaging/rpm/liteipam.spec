Name:           liteipam
Version:        0.1.0
Release:        1%{?dist}
Summary:        Lightweight IP address manager

License:        MIT
URL:            https://example.invalid/liteipam
Source0:        %{name}-%{version}.tar.gz

BuildArch:      noarch
BuildRequires:  python3-devel
BuildRequires:  python3-setuptools
BuildRequires:  systemd-rpm-macros
Requires:       python3
Requires(pre):  shadow-utils
%{?systemd_requires}

%description
LiteIPAM is a lightweight command-line IPAM with an optional HTTPS API,
SQLite storage, CSV import, and JSON output for automation tools.

%prep
%autosetup

%build
%py3_build

%install
%py3_install

install -Dpm 0640 packaging/liteipam.conf %{buildroot}%{_sysconfdir}/liteipam/liteipam.conf
install -Dpm 0644 packaging/liteipam.service %{buildroot}%{_unitdir}/liteipam.service
install -Dpm 0644 packaging/liteipam.sysusers %{buildroot}%{_sysusersdir}/liteipam.conf
install -Dpm 0644 packaging/liteipam.tmpfiles %{buildroot}%{_tmpfilesdir}/liteipam.conf
install -dpm 0750 %{buildroot}%{_sharedstatedir}/liteipam
install -dpm 0750 %{buildroot}%{_sysconfdir}/liteipam
install -dpm 0750 %{buildroot}%{_sysconfdir}/liteipam/tls
touch %{buildroot}%{_sysconfdir}/liteipam/api-token
chmod 0640 %{buildroot}%{_sysconfdir}/liteipam/api-token

%pre
getent group liteipam >/dev/null || groupadd -r liteipam
getent passwd liteipam >/dev/null || \
    useradd -r -g liteipam -d %{_sharedstatedir}/liteipam -s /sbin/nologin \
    -c "LiteIPAM service user" liteipam
exit 0

%post
%systemd_post liteipam.service
%tmpfiles_create liteipam.conf

%preun
%systemd_preun liteipam.service

%postun
%systemd_postun_with_restart liteipam.service

%files
%license LICENSE
%doc README.md
%{python3_sitelib}/liteipam*
%{_bindir}/liteipam
%{_unitdir}/liteipam.service
%{_sysusersdir}/liteipam.conf
%{_tmpfilesdir}/liteipam.conf
%dir %attr(0750,root,liteipam) %{_sysconfdir}/liteipam
%dir %attr(0750,root,liteipam) %{_sysconfdir}/liteipam/tls
%config(noreplace) %attr(0640,root,liteipam) %{_sysconfdir}/liteipam/liteipam.conf
%config(noreplace) %attr(0640,root,liteipam) %{_sysconfdir}/liteipam/api-token
%dir %attr(0750,liteipam,liteipam) %{_sharedstatedir}/liteipam

%changelog
* Fri May 22 2026 LiteIPAM maintainers <maintainers@example.invalid> - 0.1.0-1
- Initial package
