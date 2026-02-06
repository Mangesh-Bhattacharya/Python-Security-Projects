import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin

output_node = "../Breethicha_work/node.csv"
output_edge = "../Breethicha_work/edge.csv"

# Setup
start_url = "https://ontariotechu.ca/"
to_do_list = [start_url]
visited = set()
edges = []

# The Loop (The "Engine")
while len(visited) < 100 and to_do_list:
    # Grab the first URL from the list
    current_url = to_do_list.pop(0) 

    if current_url not in visited:
        # Download the page
        response = requests.get(current_url)
        visited.add(current_url)

# Find all links on that page
        soup = BeautifulSoup(response.text, "html.parser")
        for link in soup.find_all('a'):
            href = link.get('href')
            if href:
                # Combine relative links (like "/about") with the main domain
                full_url = urljoin(current_url, href)

#Save the connection (Edge) and add to To-Do List
                edges.append((current_url, full_url))
                to_do_list.append(full_url)

print(f"Done! Found {len(visited)} pages and {len(edges)} connections.")