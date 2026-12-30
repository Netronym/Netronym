// The record data templates of the Rust record kinds (`record_data_template`), by class path.
export const TEMPLATES: Record<string, string> = {
  "WhatIsMyDns.App": "",
  "Failover.Address": "{\n  \"primary\": [\n    \"1.1.1.1\",\n    \"::1\"\n  ],\n  \"secondary\": [\n    \"2.2.2.2\",\n    \"::2\"\n  ],\n  \"serverDown\": [\n    \"3.3.3.3\"\n  ],\n  \"healthCheck\": \"https\",\n  \"healthCheckUrl\": \"https://www.example.com/\",\n  \"allowTxtStatus\": false\n}",
  "Failover.CNAME": "{\n  \"primary\": \"in.example.org\",\n  \"secondary\": [\n    \"sg.example.org\",\n    \"eu.example.org\"\n  ],\n  \"serverDown\": \"status.example.org\",\n  \"healthCheck\": \"tcp443\",\n  \"allowTxtStatus\": false\n}",
  "WeightedRoundRobin.Address": "{\n  \"ipv4Addresses\": [\n    {\n       \"address\": \"1.1.1.1\",\n       \"weight\": 5,\n       \"enabled\": true\n    },\n    {\n       \"address\": \"2.2.2.2\",\n       \"weight\": 3,\n       \"enabled\": true\n    }\n  ],\n  \"ipv6Addresses\": [\n    {\n       \"address\": \"::1\",\n       \"weight\": 2,\n       \"enabled\": true\n    },\n    {\n       \"address\": \"::2\",\n       \"weight\": 3,\n       \"enabled\": true\n    }\n  ]\n}",
  "WeightedRoundRobin.CNAME": "{\n  \"cnames\": [\n    {\n      \"domain\": \"api.example.com\",\n      \"weight\": 3,\n      \"enabled\": true\n    },\n    {\n      \"domain\": \"api.example.net\",\n      \"weight\": 1,\n      \"enabled\": true\n    }\n  ]\n}",
  "WildIp.App": "{\n  \"allowedNetworks\": [\n    \"0.0.0.0/0\",\n    \"::/0\"\n  ]\n}",
  "NoData.App": "{\n  \"blockedTypes\": [\n    \"A\",\n    \"AAAA\",\n    \"ANY\"\n  ]\n}",
  "DnsBlockList.App": "{\n  \"dnsBlockLists\": [\n    \"ipblocklist1\",\n    \"domainblocklist1\"\n  ]\n}",
  "GeoCountry.Address": "{\n  \"IN\": [\n    \"1.1.1.1\",\n    \"2.2.2.2\"\n  ],\n  \"AS1234\": [\n    \"3.3.3.3\"\n  ],\n  \"custom-group\": [\n    \"4.4.4.4\"\n  ],\n  \"default\": [\n    \"5.5.5.5\"\n  ]\n}",
  "GeoCountry.CNAME": "{\n  \"IN\": \"in.example.com\",\n  \"AS1234\": \"as1234.example.com\",\n  \"custom-group\": \"custom.example.com\",\n  \"default\": \"{CountryCode}.example.com\"\n}",
  "GeoContinent.Address": "{\n  \"EU\": [\n    \"1.1.1.1\",\n    \"2.2.2.2\"\n  ],\n  \"AS1234\": [\n    \"3.3.3.3\"\n  ],\n  \"custom-group\": [\n    \"4.4.4.4\"\n  ],\n  \"default\": [\n    \"5.5.5.5\"\n  ]\n}",
  "GeoContinent.CNAME": "{\n  \"EU\": \"eu.example.com\",\n  \"AS1234\": \"as1234.example.com\",\n  \"custom-group\": \"custom.example.com\",\n  \"default\": \"{ContinentCode}.example.com\"\n}",
  "GeoDistance.Address": "[\n  {\n    \"name\": \"server1-mumbai\",\n    \"lat\": \"19.07283\",\n    \"long\": \"72.88261\",\n    \"addresses\": [\n      \"1.1.1.1\"\n    ]\n  },\n  {\n    \"name\": \"server2-london\",\n    \"lat\": \"51.50853\",\n    \"long\": \"-0.12574\",\n    \"addresses\": [\n      \"2.2.2.2\"\n    ]\n  }\n]",
  "GeoDistance.CNAME": "[\n  {\n    \"name\": \"server1-mumbai\",\n    \"lat\": \"19.07283\",\n    \"long\": \"72.88261\",\n    \"cname\": \"mumbai.example.com\"\n  },\n  {\n    \"name\": \"server2-london\",\n    \"lat\": \"51.50853\",\n    \"long\": \"-0.12574\",\n    \"cname\": \"london.example.com\"\n  }\n]",
};
