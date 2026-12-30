# WMI Remote Execution Lab
A browser-only simulation. Nothing is executed. Run these on your own computer (not on the lab's Kali or Windows), in this folder. Requires Node.js 20 or later.

## Run locally
    node -v          # shows your Node.js version
    npm install      # downloads the dependencies
    npm run dev      # starts the server; open http://localhost:5173

## Production build
    npm run build    # type-checks, then writes the site to dist/
    npm run preview  # serves dist/ at http://localhost:4173

Use localhost or HTTPS: browsers disable SHA-256 (crypto.subtle) on plain HTTP addresses.

## GitHub Pages
1. Create an empty GitHub repository named wmi-lab.
2. Replace YOUR_USER below with your GitHub account name, then run:

        git init                 # creates the local repository
        git add .                # stages every file
        git commit -m "WMI lab"  # records them
        git branch -M main       # names the branch main
        git remote add origin https://github.com/YOUR_USER/wmi-lab.git
        git push -u origin main  # uploads

3. In the repository: Settings > Pages > Source: GitHub Actions.
4. In the Actions tab, run or re-run "Deploy to Pages". The site is at https://YOUR_USER.github.io/wmi-lab/

## Teacher answer key
ip a, ping -c 4 192.168.56.110, nmap -Pn -p 135,445 192.168.56.110, impacket-wmiexec -h,
impacket-wmiexec LAB/analyst:LabPassword123!@192.168.56.110, hostname, whoami, ipconfig
