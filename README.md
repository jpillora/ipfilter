# ipfilter

A package for IP Filtering in Go (golang)

[![Go Reference](https://pkg.go.dev/badge/github.com/jpillora/ipfilter.svg)](https://pkg.go.dev/github.com/jpillora/ipfilter) [![Tests](https://github.com/jpillora/ipfilter/actions/workflows/test.yml/badge.svg)](https://github.com/jpillora/ipfilter/actions/workflows/test.yml)

### Install

```
go get github.com/jpillora/ipfilter
```

Requires Go 1.25 or newer.

### Load data at runtime

Default builds start with embedded country and ASN tables. To update them
without recompiling, download `ipfilter-data-v1.bin.gz` and load it at startup
or while your program is running. [ipfilter releases](https://github.com/jpillora/ipfilter/releases)

```go
func loadIPData(path string) error {
    file, err := os.Open(path)
    if err != nil {
        return err
    }
    defer file.Close()
    return ipfilter.LoadDataReader(file)
}
```

If you already have the compressed blob in memory, call `ipfilter.LoadData(blob)`.
Both loaders update existing filters. A failed load leaves the current tables
in use, including the embedded tables if you have yet to load a blob.

To distribute the tables separately, build your program with
`go build -tags ipfilter_noembed`. This tag also takes precedence over
`ipasn_gzip`. Load a blob before enabling country-based rules or calling
`ipasn.Lookup`. Until then, the tagged build returns an empty country and a
zero ASN, so filters fall back to their IP rules and default policy.

### Features

* Simple
* Thread-safe
* IPv4 / IPv6 support
* Subnet support with prefix tree lookups
* Location filtering (via embedded [MaxMind GeoLite2-Country](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) data)
* Simple HTTP middleware

### Usage

**Country-block HTTP middleware**

```go
h := http.Handler(...)
myProtectedHandler := ipfilter.Wrap(h, ipfilter.Options{
    //block requests from China and Russia by IP
    BlockedCountries: []string{"CN", "RU"},
})
http.ListenAndServe(":8080", myProtectedHandler)
```

**Trusted reverse proxy middleware**

Only accept forwarding headers when the direct peer belongs to your proxy
network:

```go
myProtectedHandler := ipfilter.Wrap(h, ipfilter.Options{
    BlockedCountries: []string{"CN", "RU"},
    TrustProxyCIDR:   "10.0.0.0/8",
})
```

`TrustProxy: true` remains supported with its legacy trust-all behavior; its
compatibility CIDR defaults to `0.0.0.0/0` while still accepting IPv6 proxy
peers. Prefer an explicit, narrow `TrustProxyCIDR` for new code. Invalid CIDRs
panic during construction so a proxy configuration typo cannot silently weaken
the filter.

**Country-block stand-alone**

```go
f := ipfilter.New(ipfilter.Options{
    BlockedCountries: []string{"CN"},
})

f.Blocked("116.31.116.51") //=> true (CN)
f.Allowed("216.58.199.67") //=> true (US)
```

**Async allow LAN hosts middleware**

```go
f := ipfilter.New(ipfilter.Options{
    BlockByDefault: true,
})

go func() {
	time.Sleep(15 * time.Second)
	//react to admin change....
	f.AllowIP("192.168.0.23")
}()

h := http.Handler(...)
myProtectedHandler := f.Wrap(h)
http.ListenAndServe(":8080", myProtectedHandler)
```

**Allow your entire LAN only**

```go
f := ipfilter.New(ipfilter.Options{
    AllowedIPs: []string{"192.168.0.0/24"},
    BlockByDefault: true,
})
//only allow 192.168.0.X IPs
f.Allowed("192.168.0.42") //=> true
f.Allowed("10.0.0.42") //=> false
```

... and with dynamic list updates

```go
//and allow 10.X.X.X
f.AllowIP("10.0.0.0/8")
f.Allowed("10.0.0.42") //=> true
f.Allowed("203.25.111.68") //=> false
//and allow everyone in Australia
f.AllowCountry("AU")
f.Allowed("203.25.111.68") //=> true
```

**Check with `net.IP`**

```go
f.NetAllowed(net.IP{203,25,111,68}) //=> true
```

**Low-level single IP to country**

```go
f.IPToCountry("203.25.111.68") //=> "AU"
f.NetIPToCountry(net.IP{203,25,111,68}) //=> "AU"
```

**Advanced HTTP middleware**

Make your own with:

```go
func (m *myMiddleware) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	//use remote addr as it cant be spoofed
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	//show simple forbidden text
	if !m.IPFilter.Allowed(ip) {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}
	//success!
	m.next.ServeHTTP(w, r)
}
```

#### Issues

* Due to the nature of IP address allocation, determining location based of a
  single IP address is quite difficult (if you're not Google) and is therefore
  not very reliable. For this reason `BlockByDefault` is off by default.

#### Todo

* Investigate reliability of other detectable attributes
* Add TOR/anonymizer filter options
* Add great-circle distance filter options (e.g. Allow 500KM radius from code/lat,lon)

#### Credits

* This product includes GeoLite2 data created by MaxMind, available from
  https://www.maxmind.com.

#### Change log

* v1.0.0 Use MaxMindDB IP data
* v1.1.0 Use IP2Location LITE IP data
* v1.2.3 Upgrade iploc, requires Go 1.16
* v1.3.0 Replace phuslu/iploc with embedded MaxMind GeoLite2-Country data
* v1.4.0 Add embedded MaxMind GeoLite2-ASN lookups
