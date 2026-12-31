%global appid io.github.GeorgiRim.WineDevices
Name:           wine-devices-gnome
Version:        2.5.0
Release:        0.1.beta1%{?dist}
Summary:        Device manager for Wine and Bottles on GNOME
License:        LicenseRef-Unspecified
BuildArch:      noarch
Source0:        %{name}.py
Source1:        %{appid}.desktop
Source2:        %{appid}.svg
Source3:        README.md
Source4:        wine-probe.exe
Source5:        wine-probe32.exe
Source6:        wine-probe.c
BuildRequires:  desktop-file-utils
BuildRequires:  python3 >= 3.10
Requires:       python3 >= 3.10
Requires:       python3-gobject
Requires:       python3-pyudev
Requires:       gtk4 >= 4.10
Requires:       libadwaita >= 1.5
Requires:       acl
Requires:       polkit
Requires:       /usr/bin/udevadm
Suggests:       wine
Recommends:     winetricks

%description
Native GTK 4 and libadwaita application for managing COM and LPT ports,
HID access, drives and permissions across Wine prefixes and Bottles.
No device access is granted during installation.

%prep
%build
%install
install -Dpm0755 %{SOURCE0} %{buildroot}%{_bindir}/%{name}
install -Dpm0644 %{SOURCE1} %{buildroot}%{_datadir}/applications/%{appid}.desktop
install -Dpm0644 %{SOURCE2} %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/%{appid}.svg
install -Dpm0644 %{SOURCE3} %{buildroot}%{_datadir}/doc/%{name}/README.md
install -Dpm0644 %{SOURCE4} %{buildroot}%{_datadir}/%{name}/probe/wine-probe.exe
install -Dpm0644 %{SOURCE5} %{buildroot}%{_datadir}/%{name}/probe/wine-probe32.exe
install -Dpm0644 %{SOURCE6} %{buildroot}%{_datadir}/doc/%{name}/wine-probe.c

%check
desktop-file-validate %{buildroot}%{_datadir}/applications/%{appid}.desktop
%{buildroot}%{_bindir}/%{name} --self-test

%files
%{_bindir}/%{name}
%{_datadir}/applications/%{appid}.desktop
%{_datadir}/icons/hicolor/scalable/apps/%{appid}.svg
%{_datadir}/%{name}/
%doc %{_datadir}/doc/%{name}
