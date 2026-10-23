# Attack tree
Voici un attack tree de la situation de base
```mermaid
graph TD
    GOAL["Récupérer le secret (hash + salt)"]
    GOAL --> SW["Voie logicielle"]
    GOAL --> HW["Voie matérielle : voltage glitching"]
    SW --> SW1["Serial USB 115200 → leurre"]
    SW --> SW2["Dump flash (avrdude) + strings"]
    SW --> SW3["Canal UART pin 11 @ 9600 + brute-force"]
    SW3 --> SWOK["Mot de passe trouvé ✅"]
    HW --> HW1["Arduino complet → alim trop rigide ❌"]
    HW --> HW2["ATMega sur breadboard → glitch efficace"]
    HW2 --> HW3["Firmware early-exit → pas de bypass ❌"]
    HW2 --> HW4["Firmware rendu vulnérable (noinline, 1 branchement) → pas de bypass ❌ — plafond Nano"]
    HW4 --> HWSEC["Effet secondaire : fuite mémoire ✅"]
```

---

# Découverte de la carte
La première chose que j'ai faite, c'est communiquer en serial avec l'arduino, via le port USB-B.
J'ai utilisé un baudrate de 115200, puisque c'est ce qu'on a utilisé pour upload le firmware.
Autrement, j'aurais testé un peu tous les baudrates standards, voir si l'un me renvoie des choses cohérentes.
J'aurais aussi pu essayer d'analyser le timing justement des trames sur le port serial.
Ici, 115200 de baudrate m'a renvoyé "Welcome to the vault. This is not the main entrance."

La seconde chose que j'ai essayée, est de récupérer le code depuis l'arduino.
Me fiant au nom du fichier, je pensais que le firmware flashé de base était "secure", donc encrypté.
Via ce [tuto](https://github.com/thomasbbrunner/arduino-reverse-engineering), j'ai récupéré le binaire, et le hex via ces 2 commandes:
```bash
avrdude -p m328p -c arduino -D -P/dev/ttyACM0 -b 115200 -v -U flash:r:flashdump.bin:r
avrdude -p m328p -c arduino -D -P/dev/ttyACM0 -b 115200 -v -U flash:r:flashdump.hex:i
```

En utilisant la commande *strings* sur le binaire, on peut observer les strings contenues dans le binaire.
On retrouve, entre autres, le message reçu lorsqu'on lui parle en serial.
J'ai aussi pu générer un code assembleur de ce qui se passe dans l'arduino.

---

# Identifier le canal
Le serial nous laisse donc sous-entendre qu'il faut essayer de trouver une autre façon de communiquer avec l'arduino.
On sait qu'une doit exister puisqu'on doit pouvoir lui donner un mot de passe, pour qu'il nous rende le hash.
J'ai utilisé pour cela un Logic Analyzer. Selon le wiki, j'ai installé le driver sigrok-firmware-fx2lafw et j'ai utilisé le logiciel pulseview pour voir des résultats.
J'ai donc essayé différentes pins pour voir s'il y avait de l'activité sur l'une d'elles.

![](https://github.com/Spinaker19/embedded_security/blob/main/Notes/pulseview_id_tx.png)
On peut observer un signal sur la pin 1 (miroir du serial), et sur la pin 11. On peut donc tenter une communication sur la pin 11.

---

# Attaque Software
En se connectant en UART sur la pin 11 pour le TX et en testant les autres pins pour la RX, je peux lancer une connexion UART via un FT232RL converter.
Je fais ensuite une for loop qui essaye toutes les strings trouvées dans le binaire comme mot de passe.
Voici le script:
```python
import subprocess
import serial

PORT = "/dev/ttyUSB0"
BAUD = "9600"
correct_mdp = ""

# Get the potential MDP from the strings contained in the flashdump binary 
potential_mdp = subprocess.run(["strings", "source_code/flashdump.bin"], capture_output=True, text=True).stdout
potential_mdp = potential_mdp.split("\n")

# Connect to the device
ser = serial.Serial(PORT, BAUD)

# Wait for the device to be ready
ser.write(b'\n')
ser.read_until(b'\n')  # Wait for the device to respond

# Try each potential MDP and check the response
for mdp in potential_mdp:

    print(f"Trying MDP: {mdp}")
    ser.write(mdp.encode() + b'\n') 
    response = ser.read_until(b'Enter password:')

    if response.decode().strip().__contains__("hash"):
        print("-- Valid MDP found! ---")
        print(f"Found valid MDP: {mdp}")
        correct_mdp = mdp
        break

# If mdp found, get hash and salt
if mdp != "":
    ser.write(correct_mdp.encode() + b'\n')
    response = ser.read_until(b'Enter password:')
    response = response.decode().strip().split("\n")
    hash = [x for x in response if x.__contains__("hash")]
    salt = [x for x in response if x.__contains__("salt")]
    print(f"{hash[0]}")
    print(f"{salt[0]}")
```
Je trouve donc le mot de passe: f7-@Jp0w.<br>
Il me rend donc le hash: 35F14EE7A7BA11A4852335A7D8D60E5B49F6EEDE46627CDA79CCA8D043AC028A<br>
ainsi que le salt: 643A3823<br>

Ceci dit, aucune attaque hardware n'a ici été réalisée, il y a juste eu un câblage sur les pins de l'arduino.
La prochaine étape est donc d'essayer de faire des attaques hardware pour trouver le mot de passe de cette façon, et non de façon software.

---

# Attaque Hardware
Pour ce projet, j'ai décidé d'explorer la solution du fault injection, et plus spécifiquement du voltage glitching. L'idée de ce genre d'attaque est d'essayer de perturber le programme en cours en court-circuitant très brièvement, et à un instant très précis l'alimentation du micro-controller. Pour cela, la chipwhisperer nano est équipé d'une crowbar, 3 pins dont la centrale est tirée à la masse par un transistor. Si on y branche donc le VCC de l'arduino et le GND, on peut court-circuiter à un moment précis et pour un moment voulu la tension d'alimentation.

## 1re Campagne d'attaque
Une fois le hardware en place, il nous reste alors plus qu'à interfacer la chipwhisperer pour lancer une campagne d'essai. Lorsqu'on fait du voltage glitching, il y a essentiellement 2 variables. Tout l'enjeu est de trouver la bonne combinaison de ces variables, celle qui fait sauter une instruction/modifie un registre. Ces variables sont:
- *ext_offset*: quand déclencher le glitch, ici par rapport à la détection du front montant du trigger
- *repeat*: pendant combien de temps on glitch

On crée donc en début de code un genre de tableau à 2 entrées de toutes les combinaisons de ces 2 variables. Chaque combinaison doit être essayée un certain nombre de fois aussi, étant donné qu'il y a un facteur probabiliste important dans ce type d'attaque. Ca nous donne vite une quantité assez grande d'itérations à réaliser.

Après cette première campagne de test, on remarque que l'arduino n'est pas atteint par ces attaques. La raison étant une robustesse volontaire dans le design de l'arduino, conçu pour encaisser tous types d'erreurs de débutant.

La solution: désolidariser l'ATMega328p de son devkit. En mettant le micro-controller sur une breadboard, on peut court-circuiter au plus proche la tension d'alimentation de ce dernier. Le devkit ne sert alors plus qu'à fournir un 5V stable et le quartz.

| Name    | ATMega328p | Devkit                  | CWNano   |
|---------|------------|-------------------------|----------|
| Reset   | 1          | Reset                   | 5        |
| VCC     | 7          | 5V                      | 8 (VREF) |
| GND     | 8          | GND                     | 2        |
| CLK1    | 9          | 9 (Emplacement ATMega)  | /        |
| CLK2    | 10         | 10 (Emplacement ATMega) | /        |
| Rx      | 16         | /                       | 12       |
| Tx      | 17         | /                       | 10       |
| Trigger | 19         | /                       | 16       |

Via la breadboard, on récupère le 5V et le GND qu'on met dans le header glitch, le 5V au centre. L'arduino est désormais prêt à être attaqué.
Une autre solution aurait été de désouder ou au moins court-circuiter le système d'alimentation de l'arduino. Il y a entre autres 2 grosses capacités de lissage qu'on aurait pu supprimer.

## 2e Campagne d'attaque
Une fois notre nouvelle configuration hardware réalisée, on peut lancer la même campagne d'attaque. Ce coup-ci, on peut observer des glitchs. Ca va d'une simple omission de caractère dans le message renvoyé à renvoyer un seul caractère en boucle. Malheureusement, on n'est pas parvenu à faire sauter la vérification du mot de passe.
Il est alors temps de se tourner vers le code source. On remarque qu'il contient une fonction de vérification de mot de passe dite "early-exit". Cela signifie que l'arduino regarde le mot de passe caractère par caractère et sort de la vérification dès qu'un caractère est faux. Or avec du voltage glitching, on peut espérer sauter une instruction, mais pas beaucoup plus.
Le firmware a donc, par défaut, une contre-mesure implémentée empêchant le voltage glitching. Pour le bien pédagogique, le projet change alors légèrement d'objectif: on va désormais essayer de rendre le firmware vulnérable à notre attaque.

## 3e Campagne d'attaque
Grâce à Claude AI, capable de lire et interpréter des binaires, on se rend compte que la condition if n'existe pas. Elle a été "dissoute" lors de la compilation dans chaque branche de la loop. On appelle cela l'inlining, le compilateur recopie la fonction à l'endroit de l'appel pour optimiser le programme. Pour empêcher cela, on peut ajouter lors de la déclaration de la fonction ```__attribute__((noinline))```. Le compilateur créera alors un vrai call, une instruction qu'on peut tenter de sauter. On modifie aussi la fonction de vérification pour bien faire toutes les loops avant de return (on abandonne donc complètement le early-exit). On aurait aussi pu faire un simple ```if(strcmp())```. Une fois ce nouveau firmware uploadé, on peut lancer une 3e campagne, avec le même code, en ajustant simplement les timings pour ce nouveau firmware. On a aussi récupéré le firmware directement sur l'arduino, pour être sur que les changement avait bien été pris en compte.

## Résultats
```
Type de faute                         count    exemple (le plus long)
----------------------------------------------------------------------------------------------------
ACCESS DENIED (refus normal)          54945    '>>(\nCCESS DENIED\r\n\r\nEnter password:\r\n>>(\nCC
charabia (octets/répétition)          2356     'ÀàÀàÀÀàÀÀàÀÀàÀàÀÀàÀÀàÀÀàÀàÀÀàÀÀàÀÀàÀÀÀÀàÀÀàÀÀàÀÀàÀà
boucle de prompt corrompue            664      'Enter EntEnter EntEnter EntEnter EntEnter EntEnter 
Crash muet                            244      ' DENIED\r\n\r\nEnter password:\r\n'
dump mémoire (hex)                    46       '65206D61696E20656E7472616E63652E004E6F20696E7075742

DUMP MEMOIRE (resultat secondaire) : 46 tentatives ont fuite de la memoire en hex.
  hex   : 65206D61696E20656E7472616E63652E004E6F20696E7075742E20456E74657220706173 ...
  ASCII : 'e main entrance.\x00No input. Enter password:\x00>> ACCESS GRANTED'
```
On peut donc voir dans ce rapport de fin de campagne qu'on arrive toujours à glitcher l'arduino, faisant en sorte qu'il nous réponde un message erroné. Il n'y a pas de grande utilité à ça tel quel mais ça prouve tout de même qu'on arrive à influencer la puce.
Autre fait intéressant, on réceptionne de temps en temps ce qui semble être un dump mémoire. Il contient des parties du message envoyé sur l'autre communication série. 

## Interprétations
La première chose intéressante à faire avec ces résultats, c'est de créer une matrice représentant l'effet de l'attaque en fonction de ses paramètres.
![](https://github.com/Spinaker19/embedded_security/blob/main/fig2_carte_sensibilite.png)
On peut donc y voir qu'un ext_offset de ~315 semble perturber la carte de façon assez certaine. Attention cependant, perturber la carte ne veut pas dire craquer le mot de passe, mais bien simplement créer une anomalie.
On peut aussi regarder la répartition des différents types de résultats.
![](https://github.com/Spinaker19/embedded_security/blob/main/fig4_taxonomie.png)
On y voit principalement du charabia, ce qui ne nous aide pas énormément. Le dump de mémoire est minoritaire. Il pourrait être intéressant de creuser un peu de ce côté-là, voir à quel point on peut cibler ce dump.

## Piste d'amélioration
Malheureusement, la vérification n'a donc pas pu être passée avec une attaque hardware de voltage glitching. La cause la plus probable est que l'arduino fonctionne en 16MHz, soit 62,5ns par instruction. Le chipwhisperer nano a une incertitude de 200ns sur le moment où l'attaque est déclenchée, soit plus de 3 instructions. Ce serait donc intéressant de:
- Investir dans un matériel de meilleure qualité, permettant un glitching plus précis
- Manipuler la fréquence de l'arduino, non pas pour créer du clock glitching, mais simplement le ralentir de manière à ce que le chipwhisperer nano puisse glitcher une seule instruction
Les autres causes ont été écartées, que ce soit l'alimentation, le firmware, la lecture du trigger, ou encore le balayage de suffisamment de paramètres.

---

# Conclusion
En faisant un code facilitant l'attaque SPA (le early-exit est parfait pour ça), ça a en fait renforcé la résistance aux attaques de type voltage glitching. Il y a donc un compromis à trouver pour résister à ces deux attaques. Le secret n'aura donc été récupéré que de façon software. L'attaque physique a été capable d'injecter une faute mais s'est vue limitée par le matériel (nano).