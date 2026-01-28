import pandas as pd 

netflow = pd.read_excel("LongFlow4.xlsx") 

#Data exfiltration detection based on percentile 

p99 = netflow["bytes"].quantile(0.99)
p999 = netflow["bytes"].quantile(0.999)

print(f"99th percentile: {p99} bytes per flow")

potential_exfil = netflow[netflow["bytes"] > p99]
num_flows = len(potential_exfil)
total_flows = len(netflow)

potential_exfil = potential_exfil.sort_values(by="bytes", ascending=False) #sorts from largest to smallest 

print(potential_exfil[["startDate","endDate","srcIP","dstIP","srcPort","dstPort","bytes"]])
print(f"Total flows above 99th percentile: {num_flows} of {total_flows}") 
print(f"{num_flows} flows flagged as potential data exfiltration")

print(f"99.5th percentile: {p999} bytes per flow")

high_potential_exfil = netflow[netflow["bytes"] > p999]
num_flows = len(high_potential_exfil)

high_potential_exfil = high_potential_exfil.sort_values(by="bytes", ascending=False) #sorts from largest to smallest 

print(high_potential_exfil[["startDate","endDate","srcIP","dstIP","srcPort","dstPort","bytes"]])
print(f"Total flows above 99.9th percentile: {num_flows} of {total_flows}") 
print(f"{num_flows} flows flagged as high likelihood of data exfiltration")

#destination ports
print()
print("Destination ports for HIGH potential of data extraction")
port_summary = (
    high_potential_exfil
    .groupby("dstPort")
    .size()
    .reset_index(name="flow_count")
    .sort_values(by="flow_count", ascending=False)
)
print(port_summary)

#associated IP addressess
ip_exfil = (
    high_potential_exfil
    .groupby("dstIP")
    .size()
    .reset_index(name="flow_count")
    .sort_values(by="flow_count",ascending=False)
)
print()
print("Destination IP addresses affiliated with potential data extraction")
print(ip_exfil)

#suspicious time

netflow["startDate"] = pd.to_datetime(netflow["startDate"]) 

potential_exfil["hour"] = potential_exfil["startDate"].dt.hour

outside_business_hours = potential_exfil[
    (potential_exfil["hour"] < 9) |
    (potential_exfil["hour"] >= 17)
]

print()
print("Flows captured outside of business hours (9-5)")
print(outside_business_hours[
    ["startDate","srcIP","dstIP","dstPort","bytes"]
].sort_values(by="bytes", ascending=False))




'''
#suspicious ports
SUSPICIOUS_PORTS = [20, 21, 22, 23, 53, 80, 123, 1900, 4444, 6667, 3389]  #vulnerable ports/potential data exfiltration ports
potential_exfil = netflow[netflow["bytes"] > p99]
potential_exfil_ports = potential_exfil[potential_exfil["dstPort"].isin(SUSPICIOUS_PORTS)]
print(potential_exfil_ports[["startDate","endDate","srcIP","dstIP","srcPort","dstPort","bytes"]])
print(f"Flows above 99th percentile on suspicious ports: {len(potential_exfil_ports)}")
'''
